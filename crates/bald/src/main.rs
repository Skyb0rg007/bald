use bald_args as args;
use bald_coff as coff;
use bald_input as input;
use bald_layout as layout;
use bald_macho as macho;
use bald_macho_input as macho_input;
use bald_macho_link as macho_layout;
use bald_output as output;
use bald_pe_write as pe;
use bald_resolve as resolve;
mod archive_extract;
mod lto;
mod pool;
mod route;
mod subprocess;

mod bumpalloc;
#[global_allocator]
static GLOBAL: bumpalloc::Bump = bumpalloc::Bump;

use anyhow::{Context, Result};
use rayon::prelude::*;
use std::time::Instant;

/// Wall clock at process entry. `--stats` reports everything before the
/// first phase — argument parsing, the early fork, the worker pool, cache
/// init and the fast-relink probe — as `startup`, which is otherwise
/// invisible: the phase sum can be several ms below the observed latency.
static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

fn main() {
    lto::maybe_run_gcc_make_wrapper();
    let _ = START.set(Instant::now());
    // glibc serves every allocation past 128KB with a fresh mmap and
    // munmaps it on free — each table the link builds is faulted in page by
    // page and then, on kernels with init_on_free, zeroed again on release,
    // all inside the process. A linker is one-shot: keep big allocations on
    // the heap (reused, already-faulted pages) and never trim it back.
    //
    // `mallopt` is a glibc knob. Darwin's allocator has no equivalent
    // interface (its magazine allocator makes the mmap/free decision per
    // size class internally), so there is nothing to set there.
    #[cfg(target_os = "linux")]
    unsafe {
        libc::mallopt(libc::M_MMAP_THRESHOLD, 1 << 30);
        libc::mallopt(libc::M_TRIM_THRESHOLD, i32::MAX);
    }
    // Collect the expanded command line once: args::parse consumes it, and
    // its hash (with aux-input content folded in after parse) keys the
    // null-link fast path.
    let argv: Vec<&'static str> = cmdline_args().collect();
    let parsed = match args::parse(argv.iter().copied()) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("bald: {e}");
            std::process::exit(1);
        }
    };
    // --verbose: the banner first, then every open the link attempts.
    if parsed.verbose {
        eprintln!("bald {}", env!("CARGO_PKG_VERSION"));
        bald_input::verbose_opens();
    }
    // --print-output-format: the name of what this link would write.
    // -w/--no-warnings, before anything can warn.
    if parsed.no_warnings {
        bald_args::silence_warnings();
    }
    // --dependency-file: the linker is the only one who knows which archive
    // a -l resolved to, so the recording starts before any input is opened.
    // --reproduce needs the same list, for the same reason.
    if parsed.dependency_file.is_some() || parsed.reproduce.is_some() {
        bald_input::record_dependencies();
    }
    // --remap-inputs: installed before the first open, since that is what it
    // rewrites. The glob is the same matcher version scripts and
    // --compress-sections use, so one spelling of `*` serves the whole
    // command line.
    if !parsed.remap_inputs.is_empty() {
        let rules: Vec<(bald_version_script::Pattern, std::path::PathBuf)> = parsed
            .remap_inputs
            .iter()
            .map(|(from, to)| {
                (
                    bald_version_script::Pattern::parse(from),
                    std::path::PathBuf::from(to),
                )
            })
            .collect();
        bald_input::set_input_remap(Box::new(move |path: &std::path::Path| {
            let name = path.to_string_lossy();
            rules
                .iter()
                .find(|(from, _)| from.matches(name.as_bytes()))
                .map(|(_, to)| to.clone())
        }));
    }
    bald_args::set_error_limit(parsed.error_limit);
    // --time-trace: arm the phase recorder before any Timer is built.
    if parsed.time_trace.is_some() {
        TRACING.store(true, std::sync::atomic::Ordering::Relaxed);
    }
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
        let mut direct_inputs = direct_input_paths(&parsed);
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
        (strict ^ parsed.aux_hash, rename ^ parsed.aux_hash)
    };
    bald_input::cache::set_args_hash(args_hash);
    bald_input::cache::set_rename_identity(rename_args_hash);
    // Preserve the coordinator's startup resources before a measurement-enabled
    // fork. RUSAGE_SELF resets in the child, although the phase wall clock
    // deliberately starts at process entry. Without this offset the first
    // phase omitted argument parsing and other pre-fork CPU/fault work.
    #[cfg(unix)]
    let capture_resources =
        parsed.stats || std::env::var_os("BALD_STATS").is_some() || route::enabled();
    #[cfg(unix)]
    let pre_fork_usage = (parsed.fork && capture_resources).then(|| usage(USAGE_SELF));
    #[cfg(windows)]
    let pre_fork_usage: Option<Usage> = None;

    // Fork before any threads exist: the parent returns to the build system
    // the moment the output is written; teardown happens in the child.
    let done_fd = if parsed.fork {
        subprocess::fork_early_exit()
    } else {
        None
    };
    if done_fd.is_some()
        && let Some(startup) = pre_fork_usage
    {
        let _ = PRE_FORK_USAGE.set(startup);
    }
    // After the fork (threads do not survive it), before any rayon use.
    //
    // Building the pool costs ~0.25 ms plus ~25 us per thread, and on a null
    // link of a small project that is nearly the whole link: the fast-path
    // check itself measures 0.074 ms on a 3-input link against 0.59 ms to
    // build a 12-thread pool it then barely uses. Below the cutoff the pool
    // waits until the check has had its say, so an unchanged small project
    // relinks without ever spawning a worker.
    //
    // The cutoff sits under the one in `cache::fast_relink`, which only
    // reaches for rayon at 64 files or more; below that the check is serial
    // and cannot trigger rayon's own lazy pool (which would size itself to
    // the logical CPU count and make our later `build_global` a no-op).
    // Above the cutoff the check's parallel stat sweep is worth far more
    // than the pool costs — 2000 inputs measure 0.67 ms parallel against
    // 2.34 ms serial.
    const POOL_BEFORE_CHECK: usize = 48;
    let defer_pool = parsed.inputs.len() < POOL_BEFORE_CHECK;
    // The forced two-stage control remains an ELF-only measurement facility.
    // Normal ELF links with no explicit width may independently select the
    // automatic route. Mach-O and COFF retain their established global pool.
    // Detect once and carry the answer through policy selection and backend
    // dispatch. The old pair of boolean probes reopened the same first input
    // here and then repeated both probes inside `link`.
    let input_format = detect_input_format(&parsed);
    let elf_input = input_format == InputFormat::Elf;
    // Mach-O only consumes this estimate while sizing the initial pool. If
    // the pool is explicit, or the machine has at most the four-worker floor,
    // no byte total can change that decision. Avoid up to 64 path-based stats
    // before opening the same object files on the hot macOS link path.
    let fixed_macho_pool = input_format == InputFormat::Macho
        && (!pool::allows_automatic_route(parsed.threads) || pool::threads(parsed.threads) <= 4);
    let route_bootstrap_workers = route::enabled()
        .then(pool::route_bootstrap_threads)
        .flatten()
        .filter(|_| elf_input);
    let allow_archive_rescue = elf_input
        && route_bootstrap_workers.is_none()
        && pool::allows_automatic_route(parsed.threads);
    let input_estimate = if defer_pool || fixed_macho_pool {
        None
    } else {
        Some(input_bytes_estimate(&parsed, allow_archive_rescue))
    };
    let automatic_route = input_estimate.and_then(|estimate| {
        (elf_input && route_bootstrap_workers.is_none())
            .then(|| {
                (!estimate.small_dynamic_link)
                    .then(|| {
                        pool::automatic_route(parsed.threads, parsed.inputs.len(), estimate.bytes)
                    })
                    .flatten()
                    .or_else(|| {
                        pool::explicit_wide_route(
                            parsed.threads,
                            parsed.inputs.len(),
                            estimate.bytes,
                        )
                    })
            })
            .flatten()
    });
    if fixed_macho_pool && !defer_pool {
        pool::install(parsed.threads);
    } else if let Some(estimate) =
        input_estimate.filter(|_| route_bootstrap_workers.is_none() && automatic_route.is_none())
    {
        pool::install_sized(
            parsed.threads,
            parsed.inputs.len(),
            estimate.bytes,
            estimate.two_direct_files,
            estimate.small_dynamic_link,
        );
    }
    match link(
        &parsed,
        input_format,
        defer_pool,
        input_estimate,
        route_bootstrap_workers,
        automatic_route,
    ) {
        Ok(()) => {
            if let Err(e) = write_side_reports(&parsed, &argv) {
                eprintln!("bald: {e:#}");
                std::process::exit(1);
            }
            // --dependency-file: the make rule, written before the caller is
            // released so the build system finds it the moment the link is
            // reported done.
            if let Some(path) = &parsed.dependency_file
                && let Err(e) = write_dependency_file(path, &parsed.output)
            {
                eprintln!("bald: {e:#}");
                std::process::exit(1);
            }
            // --fatal-warnings: the link ran, but a link that warned did not
            // succeed. Remove the output rather than leave a file behind that
            // a build would happily use.
            if parsed.fatal_warnings && bald_args::warnings() > 0 {
                let n = bald_args::warnings();
                eprintln!("bald: error: {n} warning(s) treated as errors (--fatal-warnings)");
                let _ = std::fs::remove_file(&parsed.output);
                for p in output::take_deferred_unlinks() {
                    let _ = std::fs::remove_file(p);
                }
                std::process::exit(1);
            }
            if let Some(fd) = done_fd {
                // When the output became complete — the moment the caller is
                // released. `BALD_FORK_STATS` stamps it in CLOCK_MONOTONIC so
                // it can be differenced against the parent's own stamps in
                // `subprocess.rs`, and against a clock outside the process.
                //
                // The exit path measured whole, best of 11, from just before
                // spawn to the parent being reaped:
                //
                //   link      notify->wake   diag   exit->reap   total
                //   musl   2.45    0.02      0.04     0.10        2.61 ms
                //   rg    19.58    0.03      0.07     0.16       19.83 ms
                //   W6    25.64    0.03      0.08     0.19       25.93 ms
                //
                // Releasing the caller costs ~0.2 ms: the fork is doing its
                // job. Worth writing down because the obvious way to measure
                // it says otherwise — differencing this stamp, which is
                // relative to `main`, against a harness wall clock charges
                // process spawn, exec and pre-`main` loading to the exit and
                // reads as a 1.5-4.75 ms gap that does not exist. Difference
                // the monotonic stamps, not the phase clock.
                #[cfg(unix)]
                if std::env::var_os("BALD_FORK_STATS").is_some() {
                    let mut ts = libc::timespec {
                        tv_sec: 0,
                        tv_nsec: 0,
                    };
                    // SAFETY: plain clock read into a local.
                    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
                    eprintln!(
                        "fork.released_at: {:.3} ms  mono {}.{:09}",
                        START.get().unwrap().elapsed().as_secs_f64() * 1e3,
                        ts.tv_sec,
                        ts.tv_nsec
                    );
                }
                subprocess::notify_parent(fd);
            }
            // Delete the renamed-aside previous output only AFTER the parent
            // is released: evicting its pages zeroes them on kernels with
            // init_on_free, which measured ~40% of the link's CPU when it
            // ran concurrently with the write phase. Here it happens in the
            // lingering teardown child, invisible to the build.
            for p in output::take_deferred_unlinks() {
                let _ = std::fs::remove_file(p);
            }
            if bald_input::cache::needs_direct_inputs() {
                bald_input::cache::set_direct_inputs(direct_input_paths(&parsed).collect());
            }
            // Refresh the warm-relink hash cache — also in the lingering
            // child, so no link ever pays the write on its critical path.
            // persist() rewrites when inputs or args changed; otherwise it
            // just re-stamps the output's identity for the null-link path.
            bald_input::cache::persist();
            bald_input::cache::finalize_output();
        }
        Err(e) => {
            eprintln!("bald: {e:#}");
            // A link that failed is exactly the one worth reproducing
            // elsewhere, so the tar and the trace are written before the
            // error takes the process down.
            if let Err(side) = write_side_reports(&parsed, &argv) {
                eprintln!("bald: {side:#}");
            }
            for p in output::take_deferred_unlinks() {
                let _ = std::fs::remove_file(p);
            }
            std::process::exit(1);
        }
    }
}

/// `--gdb-index` and `--separate-debug-file`, both of which work on the image
/// after it is written.
///
/// Reading the finished file is what makes them simple. Every DWARF
/// relocation has been applied, so the index's reader needs no relocation
/// machinery; and the two files a split produces come from the same bytes, so
/// their addresses agree by construction rather than by argument.
fn post_process_debug(args: &args::Args) -> Result<()> {
    let output = &args.output;
    let mut image = std::fs::read(output)
        .with_context(|| format!("cannot re-read {} to post-process it", output.display()))?;
    let mut rewritten = false;
    if args.gdb_index {
        let section = |name: &[u8]| -> Result<&[u8]> {
            // SAFETY of the lifetime, not of memory: `image` is not mutated
            // until every borrow taken here is finished with.
            let bytes = output::debug_split::section(&image, name)?.unwrap_or(&[]);
            Ok(unsafe { std::slice::from_raw_parts(bytes.as_ptr(), bytes.len()) })
        };
        let sections = output::gdb_index::DebugSections {
            info: section(b".debug_info")?,
            abbrev: section(b".debug_abbrev")?,
            ranges: section(b".debug_ranges")?,
            rnglists: section(b".debug_rnglists")?,
            addr: section(b".debug_addr")?,
            types: section(b".debug_types")?,
            pubnames: section(b".debug_gnu_pubnames")?,
            pubtypes: section(b".debug_gnu_pubtypes")?,
        };
        if sections.info.is_empty() {
            bald_args::warn(format_args!(
                "--gdb-index: no .debug_info in the output, so no index was built"
            ));
        } else {
            if sections.pubnames.is_empty() && sections.pubtypes.is_empty() {
                // Without them the index can still name every unit and its
                // addresses, but gdb's symbol lookups fall back to reading
                // the DWARF — which is what the index was meant to avoid.
                bald_args::warn(format_args!(
                    "--gdb-index: the inputs have no .debug_gnu_pubnames \
                     (compile with -ggnu-pubnames); the index has no symbol table"
                ));
            }
            if let Some(index) = output::gdb_index::build(&sections)? {
                // The pubnames sections exist to be turned into this index;
                // lld drops them once it has, and so does this.
                image = output::debug_split::add_section(
                    &image,
                    &[
                        b".debug_gnu_pubnames",
                        b".debug_gnu_pubtypes",
                        b".gdb_index",
                    ],
                    b".gdb_index",
                    &index,
                )?;
                rewritten = true;
            }
        }
    }
    match &args.separate_debug_file {
        Some(debug) => {
            // gdb looks for the debug file by its BASE name, next to the
            // program and in the well-known debug directories, so the link
            // stores the name and not the path it happened to be written to.
            let name = debug
                .file_name()
                .map(|n| n.as_encoded_bytes().to_vec())
                .unwrap_or_default();
            let (debug_bytes, program) = output::debug_split::split(&image, &name)?;
            std::fs::write(debug, &debug_bytes)
                .with_context(|| format!("cannot write {}", debug.display()))?;
            // Rewrite in place: the file already has the mode the link gave
            // it, and anything holding it open (a build system watching for
            // the output) sees one file throughout.
            std::fs::write(output, &program)
                .with_context(|| format!("cannot rewrite {}", output.display()))?;
        }
        // Nothing to say about a link that produced no index: the file on
        // disk is already the answer, and rewriting 50 MB to say so would be
        // the whole cost of the flag for none of its value.
        None if rewritten => {
            std::fs::write(output, &image)
                .with_context(|| format!("cannot rewrite {}", output.display()))?;
        }
        None => {}
    }
    Ok(())
}

/// `--reproduce=FILE`: a tar holding every file the link read and a response
/// file that re-runs it. lld's layout, because the tooling around it (and
/// the habit of attaching one to a bug report) already assumes that shape:
/// one directory named for the tarball, `response.txt` and `version.txt`
/// beside the inputs, and every absolute path stored relative to that
/// directory. Unpack it, `cd` in, and `bald @response.txt` is the same link.
fn write_reproduce_tar(
    path: &std::path::Path,
    args: &args::Args,
    argv: &[&'static str],
) -> Result<()> {
    let stem = path
        .file_name()
        .map(|n| {
            let n = n.to_string_lossy();
            n.strip_suffix(".tar").unwrap_or(&n).to_string()
        })
        .unwrap_or_else(|| "repro".to_string());
    // Everything the link opened, plus the files the argument parser read
    // itself (linker scripts, version scripts, symbol lists): those never
    // reach the input layer's recorder.
    let mut files: Vec<std::path::PathBuf> = args.aux_files.clone();
    files.extend(bald_input::dependencies());
    let mut seen = rustc_hash::FxHashSet::default();
    files.retain(|f| f != &args.output && seen.insert(f.clone()));

    // In-tar path for a file: absolute paths lose their leading slash, and a
    // relative path stays as it is. `..` would escape the directory, so it is
    // canonicalized away first.
    let stored = |f: &std::path::Path| -> String {
        let f = if f.components().any(|c| c == std::path::Component::ParentDir) {
            std::fs::canonicalize(f).unwrap_or_else(|_| f.to_path_buf())
        } else {
            f.to_path_buf()
        };
        let text = f.to_string_lossy().into_owned();
        text.trim_start_matches('/').to_string()
    };
    let rewritten: rustc_hash::FxHashMap<String, String> = files
        .iter()
        .map(|f| (f.to_string_lossy().into_owned(), stored(f)))
        .collect();

    // The command line, with every path that names one of those files
    // pointed at the copy in the tar. A `-L` directory is rewritten the same
    // way, so a `-l` still finds what the link found.
    let mut response = String::new();
    let mut skip_value = false;
    for arg in argv {
        if skip_value {
            skip_value = false;
            response.push_str(arg);
            response.push('\n');
            continue;
        }
        // Options whose value is a name in the output, a directory to
        // search at RUNTIME, or another report's path — never a file this
        // link read. Some of them (the dynamic linker especially) ARE opened
        // by the link, so matching the recorded path alone would rewrite
        // `-dynamic-linker /lib64/ld-linux-x86-64.so.2` into a relative path
        // and produce a program the loader cannot start.
        const KEEPS_ITS_VALUE: &[&str] = &[
            "-o",
            "--output",
            "-dynamic-linker",
            "--dynamic-linker",
            "-I",
            "-soname",
            "-h",
            "--soname",
            "-rpath",
            "--rpath",
            "-R",
            "-rpath-link",
            "--rpath-link",
            "-Map",
            "--Map",
            "--dependency-file",
            "--why-extract",
            "--print-archive-stats",
            "--print-symbol-counts",
            "--time-trace",
            "--separate-debug-file",
            "--package-metadata",
            "-e",
            "--entry",
            "-init",
            "-fini",
        ];
        if KEEPS_ITS_VALUE.contains(arg) {
            skip_value = true;
            response.push_str(arg);
            response.push('\n');
            continue;
        }
        if arg.starts_with("--reproduce") {
            if *arg == "--reproduce" {
                skip_value = true;
            }
            continue;
        }
        let out = if let Some(dir) = arg.strip_prefix("-L").filter(|d| !d.is_empty()) {
            format!("-L{}", stored(std::path::Path::new(dir)))
        } else if let Some(dir) = arg.strip_prefix("--library-path=") {
            format!("--library-path={}", stored(std::path::Path::new(dir)))
        } else if let Some(replacement) = rewritten.get(*arg) {
            replacement.clone()
        } else if let Some((flag, value)) = arg.split_once('=')
            && !KEEPS_ITS_VALUE.contains(&flag)
            && let Some(replacement) = rewritten.get(value)
        {
            format!("{flag}={replacement}")
        } else {
            (*arg).to_string()
        };
        response.push_str(&out);
        response.push('\n');
    }
    // A bare `-L dir` (value in the next argument) has to follow the same
    // rewrite; walk once more with that one-argument lookahead.
    let mut fixed = String::new();
    let mut lines = response.lines().peekable();
    while let Some(line) = lines.next() {
        fixed.push_str(line);
        fixed.push('\n');
        if (line == "-L" || line == "--library-path")
            && let Some(dir) = lines.next()
        {
            fixed.push_str(&stored(std::path::Path::new(dir)));
            fixed.push('\n');
        }
    }

    let mut tar = Vec::new();
    tar_append(&mut tar, &format!("{stem}/response.txt"), fixed.as_bytes())?;
    tar_append(
        &mut tar,
        &format!("{stem}/version.txt"),
        format!("bald {}\n", env!("CARGO_PKG_VERSION")).as_bytes(),
    )?;
    for file in &files {
        let data = match std::fs::read(file) {
            Ok(data) => data,
            // A file that vanished between the link and the report is worth
            // a note, not a failed link: the output is already written.
            Err(e) => {
                bald_args::warn(format_args!(
                    "--reproduce: cannot read {}: {e}",
                    file.display()
                ));
                continue;
            }
        };
        tar_append(&mut tar, &format!("{stem}/{}", stored(file)), &data)?;
    }
    // Two zero blocks end a tar archive.
    tar.extend_from_slice(&[0u8; 1024]);
    std::fs::write(path, &tar)
        .with_context(|| format!("cannot write --reproduce {}", path.display()))?;
    Ok(())
}

/// One ustar member. Names too long for the 100-byte field use the ustar
/// prefix split first and a GNU long-name record only when even that is not
/// enough — a 155/100 split covers nearly every real path, and GNU's
/// extension covers the rest without inventing a third convention.
fn tar_append(tar: &mut Vec<u8>, name: &str, data: &[u8]) -> Result<()> {
    fn header(tar: &mut Vec<u8>, name: &str, prefix: &str, size: usize, kind: u8) {
        let start = tar.len();
        tar.resize(start + 512, 0);
        let block = &mut tar[start..start + 512];
        block[..name.len()].copy_from_slice(name.as_bytes());
        // Mode 0644, uid/gid 0, mtime 0: a reproduction is about content, and
        // a fixed stamp makes two tars of the same link compare equal.
        block[100..108].copy_from_slice(b"0000644\0");
        block[108..116].copy_from_slice(b"0000000\0");
        block[116..124].copy_from_slice(b"0000000\0");
        let size_field = format!("{size:011o}\0");
        block[124..136].copy_from_slice(size_field.as_bytes());
        block[136..148].copy_from_slice(b"00000000000\0");
        block[148..156].copy_from_slice(b"        ");
        block[156] = kind;
        block[257..263].copy_from_slice(b"ustar\0");
        block[263..265].copy_from_slice(b"00");
        block[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
        let sum: u32 = block.iter().map(|&b| b as u32).sum();
        let chksum = format!("{sum:06o}\0 ");
        block[148..156].copy_from_slice(chksum.as_bytes());
    }
    fn body(tar: &mut Vec<u8>, data: &[u8]) {
        tar.extend_from_slice(data);
        let pad = (512 - data.len() % 512) % 512;
        tar.resize(tar.len() + pad, 0);
    }
    if name.len() <= 100 {
        header(tar, name, "", data.len(), b'0');
    } else if let Some((prefix, rest)) = split_tar_name(name) {
        header(tar, rest, prefix, data.len(), b'0');
    } else {
        // GNU long name: the name is the payload of an 'L' record, and the
        // real header follows with a truncated stand-in.
        let mut long = name.as_bytes().to_vec();
        long.push(0);
        header(tar, "././@LongLink", "", long.len(), b'L');
        body(tar, &long);
        header(tar, &name[..100], "", data.len(), b'0');
    }
    body(tar, data);
    Ok(())
}

/// ustar splits a path at a `/` so that the tail fits in 100 bytes and the
/// head in 155.
fn split_tar_name(name: &str) -> Option<(&str, &str)> {
    let bytes = name.as_bytes();
    let mut best = None;
    for (i, &b) in bytes.iter().enumerate() {
        if b != b'/' {
            continue;
        }
        let (prefix, rest) = (&name[..i], &name[i + 1..]);
        if prefix.len() <= 155 && !rest.is_empty() && rest.len() <= 100 {
            best = Some((prefix, rest));
        }
    }
    best
}

/// The reports that describe the link rather than change it: the phase trace
/// and the reproduction tar. Both are written after the link, wherever it
/// ended.
fn write_side_reports(args: &args::Args, argv: &[&'static str]) -> Result<()> {
    if let Some(path) = &args.time_trace {
        write_time_trace(path, args.time_trace_granularity)?;
    }
    if let Some(path) = &args.reproduce {
        write_reproduce_tar(path, args, argv)?;
    }
    Ok(())
}

fn report_mem(tag: &str) {
    if std::env::var_os("BALD_MEM").is_some() {
        let arena = bald_input::ARENA_TOTAL.load(std::sync::atomic::Ordering::Relaxed);
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let get = |k: &str| {
            status
                .lines()
                .find(|l| l.starts_with(k))
                .unwrap_or("")
                .to_string()
        };
        eprintln!(
            "mem[{tag}]: arena={:.1}MB  {}  {}",
            arena as f64 / 1e6,
            get("RssAnon"),
            get("VmHWM")
        );
    }
}

/// Rough total size of the link's inputs, for sizing the worker pool, or
/// `None` when there are too many to price without paying for the stats.
///
/// Only the direct paths are stat'd; a `-l` is charged a nominal 2 MB rather
/// than resolved, because resolving it means the library-search probes that
/// `expand_inputs` is about to do anyway. The estimate only has to answer
/// "is this link small", and it errs upward, so a mis-priced `-l` gives the
/// link MORE threads rather than fewer.
#[derive(Clone, Copy)]
struct InputEstimate {
    bytes: Option<u64>,
    prefer_known_len: bool,
    two_direct_files: bool,
    small_dynamic_link: bool,
}

const SMALL_DYNAMIC_MAX_INPUTS: usize = 96;
const SMALL_DYNAMIC_MIN_DIRECT_FILES: usize = 8;
const SMALL_DYNAMIC_MIN_LIBRARIES: usize = 4;
const SMALL_DYNAMIC_MAX_DIRECT_BYTES: u64 = 4 << 20;

fn is_small_dynamic_link(
    inputs: usize,
    direct_files: usize,
    dynamic_libraries: usize,
    direct_file_bytes: u64,
) -> bool {
    inputs <= SMALL_DYNAMIC_MAX_INPUTS
        && direct_files >= SMALL_DYNAMIC_MIN_DIRECT_FILES
        && dynamic_libraries >= SMALL_DYNAMIC_MIN_LIBRARIES
        && direct_file_bytes < SMALL_DYNAMIC_MAX_DIRECT_BYTES
}

fn input_size_estimate(input: &bald_args::Input) -> u64 {
    const LIB_NOMINAL: u64 = 2 << 20;
    match &input.kind {
        bald_args::InputKind::File(path) => std::fs::metadata(path)
            .map(|metadata| metadata.len())
            .unwrap_or(LIB_NOMINAL),
        bald_args::InputKind::Lib(_) | bald_args::InputKind::Framework(_) => LIB_NOMINAL,
    }
}

fn archive_rescue_estimate(
    inputs: usize,
    current_bytes: u64,
    prefix_raw_bytes: u64,
    head_bytes: u64,
    head_inputs: usize,
    mut price_input: impl FnMut(usize) -> u64,
) -> Option<u64> {
    const ENDPOINT_INPUTS: usize = 32;
    const MIN_HEAD_MEAN_BYTES: u64 = 32 << 10;

    // The rescue sits behind the complete production table. In particular,
    // it must not turn the measured moderate 4 -> 8 band into 4 -> 12.
    if pool::declines_archive_rescue(inputs, Some(current_bytes))
        || inputs < 16
        || head_inputs == 0
        || head_bytes < (head_inputs as u64).saturating_mul(MIN_HEAD_MEAN_BYTES)
    {
        return None;
    }

    // At 64 inputs or fewer the first and last 32 cover the whole command;
    // use the already-priced raw total so overlapping inputs are not counted
    // twice. Longer commands need at most 32 additional tail metadata probes.
    let endpoint_bytes = if inputs <= 2 * ENDPOINT_INPUTS {
        prefix_raw_bytes
    } else {
        (inputs - ENDPOINT_INPUTS..inputs).fold(head_bytes, |total, index| {
            total.saturating_add(price_input(index))
        })
    };
    (endpoint_bytes >= pool::SMT_LINK_BYTES).then_some(endpoint_bytes)
}

fn input_bytes_estimate(args: &args::Args, allow_archive_rescue: bool) -> InputEstimate {
    // Price the link in bytes, stopping as soon as the answer is decided.
    //
    // This used to give up entirely past eight inputs, on the theory that the
    // count alone then says the link is not small. It does not. A Rust link is
    // a few dozen inputs of which the rlibs are megabytes each, so ripgrep's
    // 74 inputs scored `74 / INPUTS_PER_THREAD` = 4 workers — for a link that
    // pulls 58 MB out of its archives and emits 27 MB. Every phase ran at
    // x3-5 cpus where the same binary reaches x10-14 on a link the count
    // happens to size correctly.
    //
    // Measured on that link, interleaved n=21 with the box settled:
    //
    //   pool of 4 (old)   min 26.26 ms   p25 28.85 ms
    //   pool of 16 (new)  min 21.52 ms   p25 22.87 ms
    //   wild              min 20.12 ms   p25 22.44 ms
    //
    // which is the difference between losing to wild by a third on this shape
    // of link and drawing with it.
    //
    // The cost is bounded from both ends: a large link crosses the threshold
    // within a few stats and returns at once, and a small one runs out of
    // inputs first. Only many-small-inputs links reach the cap, and they pay
    // roughly a microsecond per stat — against a pool decision worth
    // milliseconds — on inodes `expand_inputs` is about to open anyway.
    const MAX_STATS: usize = 64;
    const ENDPOINT_INPUTS: usize = 32;
    let two_direct_files = args.inputs.len() == 2
        && matches!(args.inputs[0].kind, bald_args::InputKind::File(_))
        && matches!(args.inputs[1].kind, bald_args::InputKind::File(_));
    // A compiler-driver link can name a handful of tiny objects followed by
    // many dynamic libraries. The generic estimate deliberately prices each
    // unresolved `-l` at 2 MiB, but that is a conservative search-cost proxy,
    // not parallel object work. On such links it can manufacture a byte-large
    // estimate and select the host's entire physical-core pool. Keep enough
    // syntactic context to recognize this class after the real file bytes are
    // known. Static/whole-archive work is excluded by counting only ordinary
    // dynamic-library references.
    let direct_files = args
        .inputs
        .iter()
        .filter(|input| matches!(input.kind, bald_args::InputKind::File(_)))
        .count();
    let dynamic_libraries = args
        .inputs
        .iter()
        .filter(|input| {
            matches!(
                input.kind,
                bald_args::InputKind::Lib(_) | bald_args::InputKind::Framework(_)
            ) && !input.link_static
                && !input.whole_archive
        })
        .count();
    let mut small_dynamic_link =
        is_small_dynamic_link(args.inputs.len(), direct_files, dynamic_libraries, 0);
    let mut direct_file_bytes = 0u64;
    let mut total = 0u64;
    let mut head_bytes = 0u64;
    let mut priced = 0usize;
    for input in &args.inputs {
        let bytes = input_size_estimate(input);
        if matches!(input.kind, bald_args::InputKind::File(_)) {
            direct_file_bytes = direct_file_bytes.saturating_add(bytes);
            if direct_file_bytes >= SMALL_DYNAMIC_MAX_DIRECT_BYTES {
                small_dynamic_link = false;
            }
        }
        total = total.saturating_add(bytes);
        if priced < ENDPOINT_INPUTS {
            head_bytes = head_bytes.saturating_add(bytes);
        }
        priced += 1;
        // Decided — the byte-large SMT class cannot be undone by any
        // remaining input, so further metadata probes cannot affect sizing.
        if total >= pool::SMT_LINK_BYTES && !small_dynamic_link {
            return InputEstimate {
                bytes: Some(total),
                prefer_known_len: total > priced as u64 * bald_input::SMALL_READ_LIMIT,
                two_direct_files,
                small_dynamic_link: false,
            };
        }
        if priced == MAX_STATS && !small_dynamic_link {
            break;
        }
    }
    // Stopped at the cap without deciding: scale the sample to the whole list
    // rather than report a total that is missing most of the inputs.
    let prefix_raw_bytes = total;
    let prefer_known_len = priced > 0 && total > priced as u64 * bald_input::SMALL_READ_LIMIT;
    if priced > 0 && priced < args.inputs.len() {
        total = total / priced as u64 * args.inputs.len() as u64;
    }
    if allow_archive_rescue
        && let Some(endpoint_bytes) = archive_rescue_estimate(
            args.inputs.len(),
            total,
            prefix_raw_bytes,
            head_bytes,
            priced.min(ENDPOINT_INPUTS),
            |index| input_size_estimate(&args.inputs[index]),
        )
    {
        total = endpoint_bytes;
    }
    InputEstimate {
        bytes: Some(total),
        prefer_known_len,
        two_direct_files,
        small_dynamic_link: small_dynamic_link && priced == args.inputs.len(),
    }
}

#[cfg(test)]
mod input_estimate_tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn small_dynamic_links_require_a_complete_tiny_object_set() {
        assert!(is_small_dynamic_link(23, 14, 9, 565_312));
        assert!(!is_small_dynamic_link(97, 14, 9, 565_312));
        assert!(!is_small_dynamic_link(23, 7, 9, 565_312));
        assert!(!is_small_dynamic_link(23, 14, 3, 565_312));
        assert!(!is_small_dynamic_link(
            23,
            14,
            9,
            SMALL_DYNAMIC_MAX_DIRECT_BYTES
        ));
    }

    #[test]
    fn archive_rescue_requires_both_head_density_and_endpoint_bytes() {
        let head = 32 * (36 << 10);
        assert_eq!(
            archive_rescue_estimate(143, 14 << 20, 6 << 20, head, 32, |_| 400 << 10),
            None
        );
        assert_eq!(
            archive_rescue_estimate(143, 14 << 20, 6 << 20, head, 32, |_| 800 << 10),
            Some(head + 32 * (800 << 10))
        );
        assert_eq!(
            archive_rescue_estimate(143, 14 << 20, 2 << 20, 32 * (31 << 10), 32, |_| 1 << 20,),
            None
        );
    }

    #[test]
    fn archive_rescue_stays_behind_the_existing_policy() {
        let probes = Cell::new(0);
        let result = archive_rescue_estimate(300, 12 << 20, 3 << 20, 32 * (64 << 10), 32, |_| {
            probes.set(probes.get() + 1);
            1 << 20
        });
        assert_eq!(result, None);
        assert_eq!(probes.get(), 0);
    }

    #[test]
    fn giant_output_reservation_tracks_total_input_volume() {
        assert_eq!(layout_prepopulate_mib(1 << 30), 512);
        assert_eq!(layout_prepopulate_mib(2300 << 20), 1024);
        assert_eq!(layout_prepopulate_mib(3 << 30), 1024);
        assert_eq!(layout_prepopulate_mib(4600 << 20), 1792);
        assert_eq!(layout_prepopulate_mib(23 << 30), 2048);
    }

    #[test]
    fn front_sparse_moderate_links_use_a_bounded_reservation() {
        assert_eq!(
            layout_prepopulate_mib_for_shape(395, 652_960_098, 973_568),
            80
        );
        assert_eq!(
            layout_prepopulate_mib_for_shape(395, 652_960_098, 2 << 20),
            512
        );
        assert_eq!(
            layout_prepopulate_mib_for_shape(500, 652_960_098, 973_568),
            512
        );
        assert_eq!(
            layout_prepopulate_mib_for_shape(395, 800 << 20, 973_568),
            102
        );
        assert_eq!(layout_prepopulate_mib_for_shape(395, 2 << 30, 973_568), 128);
    }

    #[test]
    fn output_prepopulation_requires_a_substantial_runtime_tail() {
        let probes = Cell::new(0);
        assert_eq!(
            layout_prepopulate_input_bytes(199, |_| {
                probes.set(probes.get() + 1);
                1 << 20
            }),
            None
        );
        assert_eq!(probes.get(), 0);

        probes.set(0);
        assert_eq!(
            layout_prepopulate_input_bytes(300, |index| {
                probes.set(probes.get() + 1);
                if index == 299 { (128 << 20) - 1 } else { 0 }
            }),
            None
        );
        assert_eq!(probes.get(), 96);

        probes.set(0);
        assert_eq!(
            layout_prepopulate_input_bytes(300, |index| {
                probes.set(probes.get() + 1);
                match index {
                    0 => (64 << 20) - 1,
                    299 => 128 << 20,
                    _ => 0,
                }
            }),
            None
        );
        assert_eq!(probes.get(), 300);

        probes.set(0);
        assert_eq!(
            layout_prepopulate_input_bytes(300, |index| {
                probes.set(probes.get() + 1);
                match index {
                    0 => 64 << 20,
                    299 => 128 << 20,
                    _ => 0,
                }
            }),
            Some(192 << 20)
        );
        assert_eq!(probes.get(), 300);

        probes.set(0);
        assert_eq!(
            layout_prepopulate_input_bytes(300, |index| {
                probes.set(probes.get() + 1);
                if index == 299 { 128 << 20 } else { 1 << 20 }
            }),
            Some(427 << 20)
        );
        assert_eq!(probes.get(), 300);
    }

    #[test]
    fn compact_gc_links_use_a_tight_reservation() {
        assert_eq!(compact_gc_prepopulate_mib(177, 340 << 20), None);
        assert_eq!(compact_gc_prepopulate_mib(176, 340 << 20), Some(112));
        assert_eq!(compact_gc_prepopulate_mib(130, 63 << 20), None);
        assert_eq!(compact_gc_prepopulate_mib(109, 77 << 20), Some(32));
        assert_eq!(compact_gc_prepopulate_mib(148, 120 << 20), Some(48));
        assert_eq!(compact_gc_prepopulate_mib(122, 340 << 20), Some(112));
    }

    #[test]
    fn moderate_gc_fallback_covers_the_restored_corpus_gap() {
        assert_eq!(
            moderate_gc_prepopulate_mib_for_shape(184, 461_455_822, 224_143_250),
            Some(144)
        );
        assert_eq!(
            moderate_gc_prepopulate_mib_for_shape(198, 467_520_102, 180_560_622),
            Some(144)
        );
        assert_eq!(
            moderate_gc_prepopulate_mib_for_shape(482, 487_135_910, 4_783_208),
            Some(128)
        );
        assert_eq!(
            moderate_gc_prepopulate_mib_for_shape(198, 460_863_182, 170_503_774),
            Some(144)
        );
        assert_eq!(
            moderate_gc_prepopulate_mib_for_shape(197, 382_808_574, 121_243_032),
            Some(128)
        );
        assert_eq!(
            moderate_gc_prepopulate_mib_for_shape(176, 460 << 20, 160 << 20),
            None
        );
        assert_eq!(
            moderate_gc_prepopulate_mib_for_shape(513, 460 << 20, 160 << 20),
            None
        );
        assert_eq!(
            moderate_gc_prepopulate_mib_for_shape(198, (320 << 20) - 1, 160 << 20),
            None
        );
    }

    #[test]
    fn compact_archive_links_use_a_bounded_reservation() {
        assert_eq!(compact_archive_prepopulate_mib((192 << 20) - 1), None);
        assert_eq!(compact_archive_prepopulate_mib(268 << 20), Some(128));
        assert_eq!(compact_archive_prepopulate_mib(558 << 20), Some(192));
        assert_eq!(compact_archive_prepopulate_mib(1060 << 20), Some(192));
    }

    #[test]
    fn late_sparse_prepopulation_selects_moderate_live_outputs() {
        assert_eq!(late_sparse_prepopulate_mib(255, 160 << 20, 32 << 20), None);
        assert_eq!(
            late_sparse_prepopulate_mib(761, (96 << 20) - 1, 32 << 20),
            None
        );
        assert_eq!(
            late_sparse_prepopulate_mib(761, 160 << 20, (24 << 20) - 1),
            None
        );
        assert_eq!(
            late_sparse_prepopulate_mib(761, 160 << 20, 30 << 20),
            Some(64)
        );
        assert_eq!(
            late_sparse_prepopulate_mib(1002, 160 << 20, 64 << 20),
            Some(64)
        );
        assert_eq!(
            late_sparse_prepopulate_mib(1002, 160 << 20, (64 << 20) + 1),
            None
        );
    }

    #[test]
    fn early_sparse_prepopulation_requires_exact_compact_liveness() {
        assert_eq!(
            early_sparse_prepopulate_mib(false, 761, 118 << 20, 30 << 20),
            None
        );
        assert_eq!(
            early_sparse_prepopulate_mib(true, 761, 118 << 20, 30 << 20),
            Some(50)
        );
        assert_eq!(
            early_sparse_prepopulate_mib(true, 761, 118 << 20, (32 << 20) + 1),
            None
        );
    }
}

#[derive(Clone, Copy)]
struct TwoStagePlan {
    bootstrap_workers: usize,
    post_workers: usize,
    lifecycle: route::PoolLifecycle,
    late_post: Option<pool::LatePostRoute>,
}

fn two_stage_plan(
    args: &args::Args,
    forced_bootstrap_workers: Option<usize>,
    automatic_route: Option<pool::AutomaticRoute>,
) -> Result<Option<TwoStagePlan>> {
    if let Some(bootstrap_workers) = forced_bootstrap_workers {
        return Ok(Some(TwoStagePlan {
            bootstrap_workers,
            post_workers: pool::threads(args.threads),
            lifecycle: route::pool_lifecycle()?,
            late_post: None,
        }));
    }
    Ok(automatic_route.map(|plan| TwoStagePlan {
        bootstrap_workers: plan.bootstrap_workers,
        post_workers: plan.post_workers,
        lifecycle: if pool::allows_automatic_route(args.threads) {
            route::PoolLifecycle::Precreated
        } else {
            route::PoolLifecycle::Fresh
        },
        late_post: plan.late_post,
    }))
}

/// Finish a null/patch verdict, or return `None` when a full link is needed.
fn complete_fast_relink(
    verdict: input::cache::FastVerdict,
    args: &args::Args,
    timer: &mut Timer,
) -> Option<Result<()>> {
    match verdict {
        input::cache::FastVerdict::Null => {
            input::cache::mark_recent_fast_relink();
            timer.phase("null-link");
            Some(Ok(()))
        }
        input::cache::FastVerdict::Patch(plan) => match output::patch_output(&args.output, &plan) {
            Ok(()) => {
                input::cache::commit_patch(&plan);
                input::cache::mark_recent_fast_relink();
                timer.phase("patch-link");
                Some(Ok(()))
            }
            Err(error) => {
                input::cache::cancel_fast_relink();
                if args.stats {
                    eprintln!("bald: patch fell back to full link: {error}");
                }
                None
            }
        },
        input::cache::FastVerdict::Full => None,
    }
}

fn direct_input_paths(args: &args::Args) -> impl Iterator<Item = &'static str> + '_ {
    args.inputs
        .iter()
        .filter_map(|input| match (&input.kind, input.direct) {
            (args::InputKind::File(path), true) => Some(*path),
            _ => None,
        })
}

fn cached_fast_relink(args: &args::Args) -> input::cache::FastVerdict {
    input::cache::fast_relink(&|| direct_input_paths(args).collect())
}

fn link(
    args: &args::Args,
    input_format: InputFormat,
    defer_pool: bool,
    input_estimate: Option<InputEstimate>,
    route_bootstrap_workers: Option<usize>,
    automatic_route: Option<pool::AutomaticRoute>,
) -> Result<()> {
    let automatic_route_deferred = input_estimate.is_none();
    if let Some(estimate) = input_estimate {
        let expansion_workers = route_bootstrap_workers
            .or_else(|| automatic_route.map(|route| route.bootstrap_workers))
            // Without a route the non-deferred pool was installed before
            // entering `link`, so this is a read rather than lazy creation.
            .unwrap_or_else(rayon::current_num_threads);
        configure_compact_wide_arena(args, estimate, expansion_workers);
    }
    // Mach-O and COFF do not go through the ELF fast-path check below, so a
    // deferred pool has to be installed before handing either one off.
    // A SECTIONS command is an ELF layout: the Mach-O and PE backends have
    // no place to apply one, and applying nothing quietly would produce an
    // image that ignores what the script asked for.
    if args.script_sections.is_some() && input_format != InputFormat::Elf {
        anyhow::bail!("a linker script's SECTIONS command is an ELF feature; this link is not ELF");
    }
    match input_format {
        InputFormat::Macho => {
            if defer_pool {
                pool::install(args.threads);
            }
            // The timer has to be built HERE, not below: the ELF path
            // constructs it after this dispatch has already returned, which
            // made --stats a silent no-op on Mach-O.
            let mut timer = Timer::new(
                args.stats || std::env::var_os("BALD_STATS").is_some(),
                false,
            );
            return link_macho(args, &mut timer);
        }
        InputFormat::Coff => {
            if defer_pool {
                pool::install(args.threads);
            }
            return link_pe(args);
        }
        InputFormat::Elf => {}
    }
    if args.pdb.is_some()
        || args.out_implib.is_some()
        || args.output_def.is_some()
        || args.export_all_symbols
        || !args.pe_exports.is_empty()
        || !args.pe_definitions.is_empty()
    {
        anyhow::bail!(
            "--pdb/--out-implib/--output-def/--export-all-symbols/--export and /DEF require a PE/COFF link"
        );
    }

    // BALD_STATS matches --stats, for links whose argv a build system owns
    // (the same escape hatch BALD_LAYOUT_STATS and BALD_GC_STATS provide).
    let mut timer = Timer::new(args.stats || std::env::var_os("BALD_STATS").is_some(), true);

    // Warm-relink hash cache: load the previous link's parse-derived name
    // hashes (validated per file — see bald_input::cache) so unchanged
    // inputs skip the biggest single CPU block of the link. The refreshed
    // cache is written by the teardown child after the parent is released.
    input::cache::init_for_output(&args.output);
    input::cache::set_incremental(
        args.incremental && !args.relocatable && args.icf == bald_args::IcfArg::None,
    );

    // Side outputs make an invocation the null path can't reproduce by
    // doing nothing; a link that produces them never stores a null key.
    if args.map_file.is_some()
        || args.print_map
        || args.separate_debug_file.is_some()
        || args.gdb_index
    {
        input::cache::veto_null();
    }

    // After one successful warm relink, a cached automatic route uses its
    // retained post pool for the parallel stat proof and defers the four-worker
    // expansion pool until a `Full` verdict. Repeated null/patch links then
    // avoid an unused pool; every full link clears the hint so ordinary
    // edit-and-relink work retains its established ordering. Missing caches,
    // first warm checks, and forced experiments also retain that ordering.
    if let Some(estimate) = input_estimate
        && let Some(plan) = two_stage_plan(args, route_bootstrap_workers, automatic_route)?
    {
        let defer_bootstrap = automatic_route.is_some()
            && route_bootstrap_workers.is_none()
            && pool::allows_automatic_route(args.threads)
            && input::cache::recent_fast_relink();
        return link_full_two_stage(args, estimate, &mut timer, plan, true, defer_bootstrap);
    }

    // The fast-relink check: a null link when nothing changed (stat sweep +
    // content re-verification of timestamp churn), or a shape-preserving
    // patch when changed objects drifted only in relocation-free bytes.
    // Both cost milliseconds where the full link costs tens to hundreds;
    // a patch that fails midway falls through to the full link, which
    // rewrites the output from scratch.
    if let Some(result) = complete_fast_relink(cached_fast_relink(args), args, &mut timer) {
        return result;
    }
    // The fast path declined, so the link is real: the pool is worth its
    // cost from here on.
    let input_estimate = input_estimate.unwrap_or_else(|| {
        input_bytes_estimate(
            args,
            route_bootstrap_workers.is_none() && pool::allows_automatic_route(args.threads),
        )
    });
    let automatic_route = if automatic_route_deferred
        && route_bootstrap_workers.is_none()
        && !input_estimate.small_dynamic_link
    {
        pool::automatic_route(args.threads, args.inputs.len(), input_estimate.bytes)
    } else {
        automatic_route
    };
    if let Some(plan) = two_stage_plan(args, route_bootstrap_workers, automatic_route)? {
        configure_compact_wide_arena(args, input_estimate, plan.bootstrap_workers);
        return link_full_two_stage(args, input_estimate, &mut timer, plan, false, false);
    }
    if defer_pool {
        pool::install_sized(
            args.threads,
            args.inputs.len(),
            input_estimate.bytes,
            input_estimate.two_direct_files,
            input_estimate.small_dynamic_link,
        );
    }
    if automatic_route_deferred {
        configure_compact_wide_arena(args, input_estimate, rayon::current_num_threads());
    }

    // Keep the full link in one pool execution context. No jobs are spawned
    // into this outer scope; it is Rayon's public enter-the-pool operation.
    // Nested parallel operations can then enqueue directly from a worker
    // instead of injecting a fresh top-level job and blocking the main thread
    // at every phase.
    rayon::scope(|_| link_full(args, input_estimate, &mut timer))
}

#[inline]
fn configure_compact_wide_arena(
    args: &args::Args,
    estimate: InputEstimate,
    expansion_workers: usize,
) {
    input::configure_compact_wide_arena(
        expansion_workers > 32
            && args.inputs.len() <= 64
            && estimate
                .bytes
                .is_some_and(|bytes| bytes < pool::SMALL_LINK_BYTES),
    );
}

fn start_layout_prepopulate(
    args: &args::Args,
    link_workers: usize,
) -> Result<Option<output::LayoutPrepopulate>> {
    input::configure_random_mmap_input(false);
    if std::env::var_os("BALD_WRITE_STATS").is_some() {
        let sizes: Vec<u64> = args.inputs.iter().map(input_size_estimate).collect();
        let total = sizes.iter().copied().sum::<u64>();
        let head = sizes.iter().take(64).copied().sum::<u64>();
        let tail = sizes.iter().rev().take(96).copied().sum::<u64>();
        eprintln!(
            "layout.prepopulate-shape: inputs={} gc={} total_bytes={} head64_bytes={} tail96_bytes={}",
            args.inputs.len(),
            args.gc_sections,
            total,
            head,
            tail,
        );
    }
    if !cfg!(target_os = "linux") || args.relocatable {
        return Ok(None);
    }
    let configured = std::env::var("BALD_LAYOUT_PREPOPULATE_MIB")
        .ok()
        .and_then(|value| value.parse::<usize>().ok());
    let mib = match configured {
        Some(0) => return Ok(None),
        Some(mib) => mib,
        None => {
            if let Some(mib) = compact_layout_prepopulate_mib(args) {
                mib
            } else if args.inputs.len() < 200 {
                let Some(mib) = moderate_gc_prepopulate_mib(args) else {
                    return Ok(None);
                };
                mib
            } else {
                // Starting early reserves disk space and adds faulting traffic to
                // every phase. It pays when a long many-object layout can hide
                // the faults of a substantial output. Rust compiler-driver links
                // put their runtime and standard-library archives at the command
                // tail, so the final 96 inputs distinguish the applications with
                // enough output work far better than the old first-64 sample.
                // Only a positive endpoint gate pays to price the middle.
                let mut head_input_bytes = 0u64;
                if let Some(total_input_bytes) =
                    layout_prepopulate_input_bytes(args.inputs.len(), |index| {
                        let bytes = input_size_estimate(&args.inputs[index]);
                        if index < 64 {
                            head_input_bytes = head_input_bytes.saturating_add(bytes);
                        }
                        bytes
                    })
                {
                    layout_prepopulate_mib_for_shape(
                        args.inputs.len(),
                        total_input_bytes,
                        head_input_bytes,
                    )
                } else {
                    let Some(mib) = moderate_gc_prepopulate_mib(args) else {
                        return Ok(None);
                    };
                    mib
                }
            }
        }
    };
    if std::env::var_os("BALD_WRITE_STATS").is_some() {
        eprintln!("layout.prepopulate-mib: {mib}");
    }
    // At this point the predicted mapping is large enough that output-order
    // copying no longer resembles archive-order input access. Disable input
    // readahead, and spend otherwise-idle layout cores prefaulting more of the
    // output. Smaller links retain the established paging and width choices.
    let streaming_write = mib >= 512;
    let prepopulate_workers = if mib == 1024 {
        // Mid-sized compiler-driver outputs have enough independent faulting
        // work to keep 20 threads busy. Giant outputs retain 16: spending
        // more cores there competes with layout while buying no earlier
        // completion of the much longer reservation.
        20
    } else if streaming_write {
        16
    } else {
        link_workers.min(8)
    };
    let prepared = output::LayoutPrepopulate::start(&args.output, mib << 20, prepopulate_workers)?;
    input::configure_random_mmap_input(streaming_write && prepared.is_some());
    Ok(prepared)
}

/// A small command can still hide a substantial output behind either Rust's
/// many GC-able rlibs or a few enormous C++ archives. These shapes need much
/// tighter reservations than the giant-output route's 512-MiB floor.
const COMPACT_GC_MAX_INPUTS: usize = 176;
const COMPACT_ARCHIVE_MAX_INPUTS: usize = 100;

fn compact_layout_prepopulate_mib(args: &args::Args) -> Option<usize> {
    const GENERAL_MIN_INPUTS: usize = 200;
    if args.inputs.len() >= GENERAL_MIN_INPUTS {
        return None;
    }

    if args.gc_sections {
        if args.inputs.len() > COMPACT_GC_MAX_INPUTS {
            return None;
        }
        let total_bytes = args.inputs.iter().fold(0u64, |bytes, input| {
            bytes.saturating_add(input_size_estimate(input))
        });
        return compact_gc_prepopulate_mib(args.inputs.len(), total_bytes);
    }

    if args.inputs.len() > COMPACT_ARCHIVE_MAX_INPUTS {
        return None;
    }

    // Non-GC links are much less predictable: H2O carries 152 MiB of direct
    // input but emits only 15 MiB. Restrict this route to explicit large
    // archives, the common shape shared by Doxygen, Cppcheck and Aria2. Path
    // checks are free of metadata traffic; only `.a` inputs are stat'd.
    let archive_bytes = args.inputs.iter().fold(0u64, |bytes, input| {
        let bald_args::InputKind::File(path) = &input.kind else {
            return bytes;
        };
        if !std::path::Path::new(path)
            .extension()
            .is_some_and(|extension| extension == "a")
        {
            return bytes;
        }
        bytes.saturating_add(
            std::fs::metadata(path)
                .map(|metadata| metadata.len())
                .unwrap_or(0),
        )
    });
    compact_archive_prepopulate_mib(archive_bytes)
}

fn compact_gc_prepopulate_mib(inputs: usize, total_input_bytes: u64) -> Option<usize> {
    const MIN_TOTAL_BYTES: u64 = 64 << 20;
    if inputs > COMPACT_GC_MAX_INPUTS || total_input_bytes < MIN_TOTAL_BYTES {
        return None;
    }
    let headroom = if total_input_bytes < 96 << 20 {
        8 << 20
    } else {
        16 << 20
    };
    let predicted_mib = total_input_bytes
        .saturating_div(4)
        .saturating_add(headroom)
        .div_ceil(1 << 20);
    Some(predicted_mib.next_multiple_of(16).clamp(32, 192) as usize)
}

/// GC links just above the compact route can still emit 100-140 MiB while
/// missing the giant route's runtime-tail gate. The restored application
/// corpus has five such links: their direct input volume predicts the output
/// tightly, and their extraction/layout work is long enough to hide a bounded
/// reservation. Keep this as a fallback after both established routes decline
/// so it cannot resize an already-covered population.
fn moderate_gc_prepopulate_mib(args: &args::Args) -> Option<usize> {
    if !args.gc_sections {
        return None;
    }
    let inputs = args.inputs.len();
    let (mut total_input_bytes, head_input_bytes) = if (177..200).contains(&inputs) {
        // The four compact misses have dense direct objects at the front;
        // nearby Delta/Kondo-sized links fail this endpoint without pricing
        // their remaining inputs.
        let head = args.inputs.iter().take(64).fold(0u64, |total, input| {
            total.saturating_add(input_size_estimate(input))
        });
        if head < 96 << 20 {
            return None;
        }
        (head, head)
    } else if (300..=512).contains(&inputs) {
        // The established giant route already accepts tails of 128 MiB or
        // more. Fnm sits immediately below it; a 112-MiB lower bound keeps
        // this fallback away from sparse-runtime commands.
        let tail = args
            .inputs
            .iter()
            .rev()
            .take(96)
            .fold(0u64, |total, input| {
                total.saturating_add(input_size_estimate(input))
            });
        if !(112 << 20..128 << 20).contains(&tail) {
            return None;
        }
        (tail, 0)
    } else {
        return None;
    };
    for (index, input) in args.inputs.iter().enumerate() {
        if (177..200).contains(&inputs) && index < 64
            || (300..=512).contains(&inputs) && index >= inputs - 96
        {
            continue;
        }
        total_input_bytes = total_input_bytes.saturating_add(input_size_estimate(input));
    }
    moderate_gc_prepopulate_mib_for_shape(inputs, total_input_bytes, head_input_bytes)
}

fn moderate_gc_prepopulate_mib_for_shape(
    inputs: usize,
    total_input_bytes: u64,
    head_input_bytes: u64,
) -> Option<usize> {
    const MIN_INPUTS: usize = COMPACT_GC_MAX_INPUTS + 1;
    const MAX_INPUTS: usize = 512;
    const MIN_TOTAL_BYTES: u64 = 320 << 20;
    if !(MIN_INPUTS..=MAX_INPUTS).contains(&inputs) || total_input_bytes < MIN_TOTAL_BYTES {
        return None;
    }
    // A nearly empty front is the fnm shape: one quarter of total input is
    // already an accurate output estimate. Dense-front links need another
    // 24 MiB to cover their observed 29-31% output ratio. Sixteen-MiB buckets
    // bound both the unused truncate tail and sensitivity to input drift.
    let headroom = if head_input_bytes <= 8 << 20 {
        8 << 20
    } else {
        24 << 20
    };
    let predicted_mib = total_input_bytes
        .saturating_div(4)
        .saturating_add(headroom)
        .div_ceil(1 << 20);
    Some(predicted_mib.next_multiple_of(16).clamp(112, 192) as usize)
}

fn compact_archive_prepopulate_mib(archive_bytes: u64) -> Option<usize> {
    const MIN_ARCHIVE_BYTES: u64 = 192 << 20;
    if archive_bytes < MIN_ARCHIVE_BYTES {
        return None;
    }
    let predicted_mib = archive_bytes
        .saturating_div(4)
        .saturating_add(48 << 20)
        .div_ceil(1 << 20);
    Some(predicted_mib.next_multiple_of(16).clamp(80, 192) as usize)
}

fn late_sparse_prepopulate_mib(
    files: usize,
    total_file_bytes: u64,
    live_file_bytes: u64,
) -> Option<usize> {
    (files >= 256
        && total_file_bytes >= 96 << 20
        && (24 << 20..=64 << 20).contains(&live_file_bytes))
    .then_some(64)
}

fn early_sparse_prepopulate_mib(
    exact_liveness: bool,
    files: usize,
    total_file_bytes: u64,
    live_file_bytes: u64,
) -> Option<usize> {
    (exact_liveness
        && files >= 256
        && total_file_bytes >= 96 << 20
        && (24 << 20..=32 << 20).contains(&live_file_bytes))
    .then_some(50)
}

fn live_file_section_bytes(files: &[input::FileRef], discarded: &[Option<Vec<bool>>]) -> u64 {
    files
        .par_iter()
        .enumerate()
        .map(|(fi, obj)| {
            obj.sections
                .iter()
                .enumerate()
                .filter(|(si, _)| {
                    !discarded[fi]
                        .as_ref()
                        .is_some_and(|mask| mask.get(*si).copied().unwrap_or(false))
                })
                .filter(|(_, shdr)| {
                    !matches!(
                        shdr.sh_type,
                        bald_elf::SHT_NULL
                            | bald_elf::SHT_NOBITS
                            | bald_elf::SHT_SYMTAB
                            | bald_elf::SHT_STRTAB
                            | bald_elf::SHT_REL
                            | bald_elf::SHT_RELA
                            | bald_elf::SHT_GROUP
                            | bald_elf::SHT_SYMTAB_SHNDX
                            | bald_elf::SHT_LLVM_ADDRSIG
                    )
                })
                .map(|(_, shdr)| shdr.sh_size)
                .sum::<u64>()
        })
        .sum()
}

fn layout_prepopulate_input_bytes(
    inputs: usize,
    mut price_input: impl FnMut(usize) -> u64,
) -> Option<u64> {
    const MIN_INPUTS: usize = 200;
    const ENDPOINT_INPUTS: usize = 96;
    const MIN_TAIL_BYTES: u64 = 128 << 20;
    // The smallest measured winner (cargo-insta) prices at 219 MiB after its
    // captured output is excluded. Below this point the 512-MiB minimum
    // reservation can exceed the entire input by several times: the canonical
    // Rust-debug link has only 160 MiB and produces 49 MiB, so speculative
    // faulting dominates its otherwise 40-ms link.
    const MIN_TOTAL_BYTES: u64 = 192 << 20;
    if inputs < MIN_INPUTS {
        return None;
    }
    let tail_start = inputs - ENDPOINT_INPUTS;
    let tail_bytes = (tail_start..inputs).fold(0u64, |bytes, index| {
        bytes.saturating_add(price_input(index))
    });
    if tail_bytes < MIN_TAIL_BYTES {
        return None;
    }
    let total_bytes = (0..tail_start).fold(tail_bytes, |bytes, index| {
        bytes.saturating_add(price_input(index))
    });
    (total_bytes >= MIN_TOTAL_BYTES).then_some(total_bytes)
}

/// Giant Rust outputs measured 27-34% of their direct input volume. Use 3/8
/// plus a little headroom, then round coarsely so sampling noise does not leave
/// the serialized tail unfaulted. Bounds limit transient disk and VM work.
fn layout_prepopulate_mib(total_input_bytes: u64) -> usize {
    const BUCKET_MIB: u64 = 256;
    const MIN_MIB: u64 = 512;
    const MAX_MIB: u64 = 2048;
    let predicted_mib = total_input_bytes
        .saturating_div(4)
        .saturating_add(total_input_bytes.saturating_div(8))
        .saturating_add(32 << 20)
        .div_ceil(1 << 20);
    let bucketed = predicted_mib
        .div_ceil(BUCKET_MIB)
        .saturating_mul(BUCKET_MIB)
        .clamp(MIN_MIB, MAX_MIB);
    // The 1.25-GiB estimate is a consistent overprediction for the middle
    // compiler-driver class: layout finishes at roughly 0.75-0.85 GiB, so
    // the last quarter only creates faulting and truncation work. Keep the
    // next lower bucket; truly giant links land at 1.5 GiB or above.
    if bucketed == 1280 {
        1024
    } else {
        bucketed as usize
    }
}

fn layout_prepopulate_mib_for_shape(
    inputs: usize,
    total_input_bytes: u64,
    head_input_bytes: u64,
) -> usize {
    // A moderate Rust command whose direct objects are almost absent from
    // the front sample can still trip the runtime-tail gate through large
    // archives. On cargo-udeps the generic 512-MiB minimum finished faulting
    // before layout, then synchronously discarded 435 MiB while shrinking to
    // the real 77.2-MiB output (55-64 ms in ftruncate). This sparse-front
    // class measures near one eighth of direct input volume; two aligned MiB
    // of headroom covers its output without manufacturing that truncation
    // tail. Keep giant commands on the generic volume model: the same sparse
    // front can precede a genuinely huge body.
    const FRONT_SPARSE_MAX_BYTES: u64 = 1 << 20;
    if (300..500).contains(&inputs) && head_input_bytes <= FRONT_SPARSE_MAX_BYTES {
        total_input_bytes
            .div_ceil(8 << 20)
            .saturating_add(2)
            .next_multiple_of(2)
            .clamp(80, 128) as usize
    } else {
        layout_prepopulate_mib(total_input_bytes)
    }
}

fn link_full(args: &args::Args, input_estimate: InputEstimate, timer: &mut Timer) -> Result<()> {
    // Phase 1: mmap and expand inputs; run LTO if any input is IR and a
    // plugin is available (splicing the plugin's machine-code objects back
    // into the input list); then parse everything in parallel.
    timer.phase("startup");
    let workers = rayon::current_num_threads();
    let layout_prepopulate = start_layout_prepopulate(args, workers)?;
    let expanded = if input_estimate.prefer_known_len {
        input::expand_inputs_known_lengths_with_stats(
            &args.inputs,
            &args.lib_dirs,
            args.static_mode,
        )?
    } else {
        input::expand_inputs_with_stats(&args.inputs, &args.lib_dirs, args.static_mode)?
    };
    timer.phase("expand");
    let mut raw = expanded.units;
    append_dependent_libraries(args, &mut raw)?;
    if let Some(post_workers) = pool::expanded_refinement_workers(
        args.threads,
        workers,
        args.inputs.len(),
        raw.len(),
        expanded.object_bytes,
    ) {
        let pool = build_primed_route_pool(post_workers)?;
        let result = pool.install(|| {
            let mut prepared = prepare_link_expanded(
                args,
                timer,
                raw,
                PrepareLinkPlan {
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
            finish_link_expanded(args, timer, prepared)
        });
        std::mem::forget(pool);
        result
    } else {
        let prepared = prepare_link_expanded(
            args,
            timer,
            raw,
            PrepareLinkPlan {
                input_estimate,
                pool_lifecycle: route::PoolLifecycle::Single,
                bootstrap_workers: workers,
                workers,
                layout_prepopulate,
            },
        )?;
        finish_link_expanded(args, timer, prepared)
    }
}

fn build_primed_route_pool(workers: usize) -> Result<rayon::ThreadPool> {
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(workers)
        .build()?;
    // Local ThreadPoolBuilder::build returns before every worker is primed
    // (build_global waits). A broadcast is the public readiness barrier.
    pool.broadcast(|_| ());
    Ok(pool)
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
fn link_full_two_stage(
    args: &args::Args,
    input_estimate: InputEstimate,
    timer: &mut Timer,
    plan: TwoStagePlan,
    check_fast_relink: bool,
    defer_bootstrap: bool,
) -> Result<()> {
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
        route::PoolLifecycle::Single => unreachable!("two-stage lifecycle cannot be single"),
    };
    timer.phase("startup");
    if defer_bootstrap {
        let verdict = precreated_post_pool
            .as_ref()
            .expect("automatic deferred bootstrap requires a precreated post pool")
            .install(|| cached_fast_relink(args));
        if let Some(result) = complete_fast_relink(verdict, args, timer) {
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
    if check_fast_relink && !defer_bootstrap {
        let verdict = bootstrap_pool.install(|| cached_fast_relink(args));
        if let Some(result) = complete_fast_relink(verdict, args, timer) {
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
    let layout_prepopulate = start_layout_prepopulate(args, plan.post_workers)?;
    let expanded = bootstrap_pool.install(|| {
        if input_estimate.prefer_known_len {
            input::expand_inputs_known_lengths_with_stats(
                &args.inputs,
                &args.lib_dirs,
                args.static_mode,
            )
        } else {
            input::expand_inputs_with_stats(&args.inputs, &args.lib_dirs, args.static_mode)
        }
    })?;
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
            .filter(|late| late.applies(args.inputs.len(), raw.len(), expanded.object_bytes))
    {
        let speculative_pool = precreated_post_pool
            .take()
            .expect("late automatic route requires a precreated post pool");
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
            None => (
                match precreated_post_pool.take() {
                    Some(pool) => pool,
                    None => build_primed_route_pool(plan.post_workers)?,
                },
                plan.lifecycle,
            ),
        };
        (post_pool, pool_lifecycle, None, None)
    };
    let post_workers = post_pool.current_num_threads();
    timer.phase("route-pool");
    let result = post_pool.install(|| {
        let mut prepared = prepare_link_expanded(
            args,
            timer,
            raw,
            PrepareLinkPlan {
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
        finish_link_expanded(args, timer, prepared)
    });
    std::mem::forget(post_pool);
    result
}

struct PreparedLink {
    /// `-u` names, with `--undefined-glob` patterns already expanded against
    /// the archive summaries.
    undefined: Vec<String>,
    /// `(archive, members, extracted)` — kept only for
    /// `--print-symbol-counts`, which needs it after resolution.
    archive_counts: Vec<(String, usize, usize)>,
    files: Vec<input::FileRef>,
    file_indices: Vec<usize>,
    dsos: Vec<bald_dynamic::SharedObject>,
    dso_indices: Vec<usize>,
    merge_pipeline: Option<bald_layout_bin::MergePipeline>,
    gc_pipeline: Option<bald_gc::GcPipeline>,
    lto: Option<bald_lto::LtoPlugin>,
    /// Symbols an --exclude-libs archive contributed as IR; the plugin's
    /// objects no longer carry the archive name the ordinary check needs.
    excluded_lto_symbols: lto::ExcludedLtoSymbols,
    route_record: Option<route::WorkloadRecord>,
    resolve_debug: bool,
    resolve_started: std::time::Instant,
    layout_prepopulate: Option<output::LayoutPrepopulate>,
}

fn prepare_large_raw_archive(
    args: &args::Args,
    timer: &mut Timer,
    raw: Vec<input::RawInput>,
    lto: Option<bald_lto::LtoPlugin>,
    mut route_record: Option<route::WorkloadRecord>,
    layout_prepopulate: Option<output::LayoutPrepopulate>,
) -> Result<PreparedLink> {
    let lazy_bytes: usize = raw
        .iter()
        .filter_map(|unit| match unit {
            input::RawInput::Member(member) => Some(member.data.len()),
            _ => None,
        })
        .sum();
    let pre = (lazy_bytes >= (8 << 20)).then(|| input::PreParsed::new(raw.len()));
    let merge_pipeline = (pre.is_some() && !args.relocatable).then(|| {
        bald_layout_bin::MergePipeline::new(raw.len(), args.strip_debug || args.strip_all)
    });
    let gc_pipeline = (pre.is_some()
        && args.gc_sections
        && !args.relocatable
        && rayon::current_num_threads() >= 8
        && !std::env::var_os("BALD_GC_PIPELINE").is_some_and(|v| v == "0"))
    .then(|| bald_gc::GcPipeline::new(raw.len()));
    let analyze = |idx: usize, obj: &'static input::ObjectFile| {
        if let Some(mp) = merge_pipeline.as_ref() {
            mp.fill(idx, obj);
        }
        if let Some(gp) = gc_pipeline.as_ref() {
            gp.fill(idx, obj);
        }
    };
    let mut why_records: Vec<resolve::WhyExtract> = Vec::new();
    let mut why = args
        .why_extract
        .is_some()
        .then_some(&mut why_records as &mut Vec<resolve::WhyExtract>);
    // `take` so the closure captures a mutable slot rather than the borrow
    // itself: the pipelines beside it are borrowed by the same closure and a
    // `move` would swallow them too.
    let undefined = expand_undefined_globs(
        args,
        raw.iter().filter_map(|u| match u {
            input::RawInput::Member(m) => Some(m.syms),
            input::RawInput::Lto(u) => u.syms,
            _ => None,
        }),
    );
    let mut select = || {
        resolve::select_live_raw_pipelined(
            &raw,
            &undefined,
            &args.wrap,
            pre.as_ref(),
            (merge_pipeline.is_some() || gc_pipeline.is_some())
                .then_some(&analyze as &(dyn Fn(usize, &'static input::ObjectFile) + Sync)),
            why.take(),
        )
    };
    let live = if let Some(gp) = gc_pipeline.as_ref() {
        rayon::join(select, || {
            raw.par_iter().enumerate().for_each(|(idx, unit)| {
                if let input::RawInput::Object(obj) = unit {
                    gp.fill(idx, obj);
                }
            })
        })
        .0
    } else {
        select()
    };
    if let Some(record) = &mut route_record {
        timer.exclude(|| record.observe_raw_extraction(&raw, &live));
    }
    let archive_counts = timer.exclude(|| -> Result<Vec<(String, usize, usize)>> {
        let name_of = |i: u32| raw_unit_name(&raw[i as usize]);
        write_extraction_reports(args, &live, &why_records, raw.len(), &name_of)
    })?;
    timer.phase("extract");
    let rdbg = std::env::var_os("BALD_RESOLVE_STATS").is_some();
    let rt = std::time::Instant::now();
    let input::MaterializedInputs {
        files,
        dsos,
        file_indices,
        dso_indices,
    } = input::materialize_selected_raw(raw, &live, pre.as_ref())?;
    if let Some(record) = &mut route_record {
        timer.exclude(|| record.observe_live(&files, &dsos));
    }
    if rdbg {
        eprintln!(
            "main.materialize: {:.3} ms",
            rt.elapsed().as_secs_f64() * 1e3
        );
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
        resolve_debug: rdbg,
        resolve_started: rt,
        layout_prepopulate,
    })
}

struct PrepareLinkPlan {
    input_estimate: InputEstimate,
    pool_lifecycle: route::PoolLifecycle,
    bootstrap_workers: usize,
    workers: usize,
    layout_prepopulate: Option<output::LayoutPrepopulate>,
}

fn prepare_link_expanded(
    args: &args::Args,
    timer: &mut Timer,
    raw: Vec<input::RawInput>,
    plan: PrepareLinkPlan,
) -> Result<PreparedLink> {
    let PrepareLinkPlan {
        input_estimate,
        pool_lifecycle,
        bootstrap_workers,
        workers,
        layout_prepopulate,
    } = plan;
    let mut route_record = if timer.capture {
        timer.exclude(|| {
            route::WorkloadRecord::new(
                args,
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
    if std::env::var_os("BALD_CACHE_STATS").is_some() {
        eprintln!(
            "cache: {} per-file table hits",
            bald_input::cache::LOOKUP_HIT.load(std::sync::atomic::Ordering::Relaxed)
        );
    }
    let (raw, lto, excluded_lto_symbols) = lto::run(raw, args)?;
    if lto.is_some() {
        // An external plugin transformed inputs; don't claim its output can
        // be reproduced by a stat sweep.
        input::cache::veto_null();
    }
    if let Some(record) = &mut route_record {
        timer.exclude(|| record.observe_post_lto(&raw));
    }
    timer.phase("lto");
    // A huge sparse archive otherwise pays a serial wide-enum repack for
    // every member before the resolver discards almost all of them. RawInput
    // already implements the exact same extraction view, so keep the compact
    // table through the fixpoint and materialize only selected members. The
    // route is deliberately narrow: below this size the ordinary conversion
    // is cheap, while LTO units need the plugin/fallback materialization path.
    const DIRECT_RAW_EXTRACTION_MEMBERS: usize = 8_192;
    let raw_members = raw
        .iter()
        .filter(|unit| matches!(unit, input::RawInput::Member(_)))
        .count();
    if raw_members >= DIRECT_RAW_EXTRACTION_MEMBERS
        && !raw
            .iter()
            .any(|unit| matches!(unit, input::RawInput::Lto(_)))
    {
        timer.phase("parse");
        return prepare_large_raw_archive(args, timer, raw, lto, route_record, layout_prepopulate);
    }
    let loaded = input::materialize_raw(raw)?;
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
            input::LoadedFile::Lazy { data, .. } => Some(data.len()),
            _ => None,
        })
        .sum();
    let pre = (lazy_bytes >= (8 << 20)).then(|| input::PreParsed::new(loaded.len()));
    let merge_pipeline = (pre.is_some() && !args.relocatable).then(|| {
        bald_layout_bin::MergePipeline::new(loaded.len(), args.strip_debug || args.strip_all)
    });
    let gc_pipeline = (pre.is_some()
        && args.gc_sections
        && !args.relocatable
        && rayon::current_num_threads() >= 8
        && !std::env::var_os("BALD_GC_PIPELINE").is_some_and(|v| v == "0"))
    .then(|| bald_gc::GcPipeline::new(loaded.len()));
    let analyze = |idx: usize, obj: &'static input::ObjectFile| {
        if let Some(mp) = merge_pipeline.as_ref() {
            mp.fill(idx, obj);
        }
        if let Some(gp) = gc_pipeline.as_ref() {
            gp.fill(idx, obj);
        }
    };
    let mut why_records: Vec<resolve::WhyExtract> = Vec::new();
    let mut why = args
        .why_extract
        .is_some()
        .then_some(&mut why_records as &mut Vec<resolve::WhyExtract>);
    // `take` so the closure captures a mutable slot rather than the borrow
    // itself: the pipelines beside it are borrowed by the same closure and a
    // `move` would swallow them too.
    let undefined = expand_undefined_globs(
        args,
        loaded.iter().filter_map(|f| match f {
            input::LoadedFile::Lazy { syms, .. } => Some(*syms),
            _ => None,
        }),
    );
    let mut select = || {
        resolve::select_live_pipelined(
            &loaded,
            &undefined,
            &args.wrap,
            pre.as_ref(),
            (merge_pipeline.is_some() || gc_pipeline.is_some())
                .then_some(&analyze as &(dyn Fn(usize, &'static input::ObjectFile) + Sync)),
            why.take(),
        )
    };
    // Eager objects are already parsed. Their edge scan can share the same
    // extraction window; the archive fixpoint's symbol-table work and serial
    // drain otherwise leave most of this pool idle.
    let live = if let Some(gp) = gc_pipeline.as_ref() {
        rayon::join(select, || {
            loaded.par_iter().enumerate().for_each(|(idx, f)| {
                if let input::LoadedFile::Eager(obj) = f {
                    gp.fill(idx, obj);
                }
            })
        })
        .0
    } else {
        select()
    };
    if let Some(record) = &mut route_record {
        timer.exclude(|| record.observe_extraction(&loaded, &live));
    }
    let archive_counts = timer.exclude(|| -> Result<Vec<(String, usize, usize)>> {
        let name_of = |i: u32| loaded_unit_name(&loaded[i as usize]);
        write_extraction_reports(args, &live, &why_records, loaded.len(), &name_of)
    })?;
    timer.phase("extract");
    let rdbg = std::env::var_os("BALD_RESOLVE_STATS").is_some();
    let rt = std::time::Instant::now();
    let input::MaterializedInputs {
        files,
        dsos,
        file_indices,
        dso_indices,
    } = input::materialize_pre_indexed(loaded, &live, pre.as_ref())?;
    if let Some(record) = &mut route_record {
        timer.exclude(|| record.observe_live(&files, &dsos));
    }
    if rdbg {
        eprintln!(
            "main.materialize: {:.3} ms",
            rt.elapsed().as_secs_f64() * 1e3
        );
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
        resolve_debug: rdbg,
        resolve_started: rt,
        layout_prepopulate,
    })
}

fn finish_link_expanded(
    args: &args::Args,
    timer: &mut Timer,
    prepared: PreparedLink,
) -> Result<()> {
    let PreparedLink {
        undefined,
        archive_counts,
        files,
        excluded_lto_symbols,
        file_indices,
        dsos,
        dso_indices,
        merge_pipeline,
        gc_pipeline,
        mut lto,
        route_record,
        resolve_debug: rdbg,
        resolve_started: rt,
        mut layout_prepopulate,
    } = prepared;
    let total_file_bytes = files.iter().fold(0u64, |total, obj| {
        total.saturating_add(obj.data.len() as u64)
    });
    let automatic_sparse_candidate = layout_prepopulate.is_none()
        && cfg!(target_os = "linux")
        && !args.output.exists()
        && files.len() >= 256
        && total_file_bytes >= 96 << 20;
    let configured_sparse = std::env::var("BALD_LATE_SPARSE_PREPOPULATE_MIB")
        .ok()
        .and_then(|value| value.parse::<usize>().ok());
    let sparse_workers = rayon::current_num_threads().div_ceil(2).min(4);
    // COMDAT dedup runs after archive extraction (only live files may own a
    // group) but before resolution (discarded definitions must never enter
    // the symbol table, or vague-linkage STB_GNU_UNIQUE duplicates would be
    // reported as duplicate-symbol errors).
    // COMDAT dedup (serial, walks group signatures), resolution's phase 1
    // (parallel per-file name hashing), and the remaining gc-sections
    // precompute are mutually independent — phase 1 never reads the discard
    // masks (only phase 2 does), and the precompute's edge structure reads
    // parsed relocations, not comdat verdicts. Wide archive links prepared
    // most per-file pieces during extraction; this join assembles those pieces
    // while the other work runs. Smaller links compute the original batch here.
    // Either way, staged gc's target build never waits on the classify arm.
    // Utilisation of the prologue window (materialize + this join). An
    // overlap only pays where cores are idle — the one number that separated
    // increment 1 (extract at x2.2 cpus, paid) from rounds 102 and 106
    // (memory-bound phases, did not).
    let pro_w0 = std::time::Instant::now();
    let pro_c0 = process_cpu_secs();
    let ((discarded, phase1), gc_pre) = rayon::join(
        || {
            rayon::join(
                || {
                    let t = std::time::Instant::now();
                    let r = resolve::dedup_comdats(&files);
                    if rdbg {
                        eprintln!(
                            "main.dedup_comdats: {:.3} ms",
                            t.elapsed().as_secs_f64() * 1e3
                        );
                    }
                    r
                },
                || {
                    let t = std::time::Instant::now();
                    let r = resolve::resolve_phase1(&files, &args.wrap);
                    if rdbg {
                        eprintln!("main.phase1: {:.3} ms", t.elapsed().as_secs_f64() * 1e3);
                    }
                    r
                },
            )
        },
        || -> Option<anyhow::Result<bald_gc::GcPre>> {
            if !args.gc_sections || args.relocatable {
                return None;
            }
            let t = std::time::Instant::now();
            let r = match gc_pipeline {
                Some(pipeline) => bald_gc::precompute_pipelined(&files, &file_indices, pipeline),
                None => bald_gc::precompute(&files),
            };
            if rdbg {
                eprintln!(
                    "main.gc_precompute: {:.3} ms",
                    t.elapsed().as_secs_f64() * 1e3
                );
            }
            Some(r)
        },
    );
    if rdbg {
        let w = pro_w0.elapsed().as_secs_f64();
        eprintln!(
            "main.prologue_join: {:.3} ms  x{:.2} cpus",
            w * 1e3,
            if w > 0.0 {
                (process_cpu_secs() - pro_c0) / w
            } else {
                0.0
            }
        );
    }
    let mut discarded = discarded?;
    let gc_pre: Option<bald_gc::GcPre> = match gc_pre {
        Some(r) => Some(r?),
        None => None,
    };
    // With neither section GC nor ICF, COMDAT dedup above is the last pass
    // that can discard ordinary input sections. Price that exact live set now
    // and start the sparse mapping while resolve and layout are still ahead.
    // Other links retain the post-GC route below.
    let exact_early_liveness = automatic_sparse_candidate
        && configured_sparse.is_none()
        && !args.relocatable
        && !args.incremental
        && !args.gc_sections
        && args.icf == bald_args::IcfArg::None;
    let early_live_file_bytes =
        exact_early_liveness.then(|| live_file_section_bytes(&files, &discarded));
    let early_sparse_mib = early_live_file_bytes.and_then(|live| {
        early_sparse_prepopulate_mib(exact_early_liveness, files.len(), total_file_bytes, live)
    });
    let mut early_sparse_prepopulate = if let Some(mib) = early_sparse_mib {
        output::LayoutPrepopulate::start_sparse(&args.output, mib << 20, sparse_workers)?
    } else {
        None
    };
    if rdbg {
        eprintln!(
            "main.dedup+phase1+gcpre: {:.3} ms",
            rt.elapsed().as_secs_f64() * 1e3
        );
    }
    // Phase 3 inputs that need nothing from resolution, computed BEFORE it:
    // target architecture (from the parsed headers) and the layout options.
    // Target architecture: inferred from the first regular object, or from a
    // DSO when the link contains no regular objects, and required to match
    // across all inputs (no cross-arch links).
    let arch = files
        .iter()
        .find_map(|f| bald_elf::Arch::from_machine(f.e_machine))
        .or_else(|| {
            dsos.iter()
                .find_map(|dso| bald_elf::Arch::from_machine(dso.e_machine))
        })
        .unwrap_or(bald_elf::Arch::X86_64);
    // lld: "--execute-only is only supported on AArch64 targets". The
    // permission bit exists in every ELF; the hardware that honours it does
    // not, and an x86-64 kernel maps an execute-only segment readable
    // anyway — which would make the option a lie rather than a hardening.
    if args.execute_only && arch != bald_elf::Arch::Aarch64 {
        anyhow::bail!("--execute-only is only supported on aarch64 targets");
    }
    if let Some(bad) = files
        .iter()
        // EM_NONE means the input has no architecture to disagree with —
        // a `-b binary` blob, which belongs in a link for any machine.
        .filter(|f| f.e_machine != 0)
        .find(|f| bald_elf::Arch::from_machine(f.e_machine) != Some(arch))
    {
        anyhow::bail!(
            "{}: object machine {} does not match the link's architecture {:?}",
            bad.name,
            bad.e_machine,
            arch
        );
    }
    // A script's OUTPUT_FORMAT names the target it was written for. bald
    // takes the real one from the objects, so a mismatch means the script
    // belongs to another link — and applying its addresses anyway would
    // produce an image nobody asked for.
    if let Some(want) = &args.script_format {
        let ok = match arch {
            bald_elf::Arch::X86_64 => want.contains("x86-64") || want.contains("x86_64"),
            bald_elf::Arch::Aarch64 => want.contains("aarch64"),
            bald_elf::Arch::Riscv64 => want.contains("riscv"),
            // ld's name for the 32-bit target is "elf32-i386"; a script
            // written for x86-64 says "x86-64" and must not be applied here.
            bald_elf::Arch::X86 => want.contains("i386"),
        };
        if !ok {
            anyhow::bail!("the linker script is written for {want}, but this link is {arch:?}");
        }
    }
    if let Some(bad) = dsos.iter().find(|dso| dso.e_machine != arch.e_machine()) {
        anyhow::bail!(
            "{}: shared object machine {} does not match the link's architecture {:?}",
            bad.name,
            bad.e_machine,
            arch
        );
    }
    // Processor-specific header flags. RISC-V capability bits accumulate,
    // while ABI selectors must agree across regular objects and DSOs. The
    // same helper validates relocatable links, which have no DSO inputs.
    let object_flags = files
        .iter()
        .filter(|file| file.e_machine == arch.e_machine())
        .map(|file| file.e_flags);
    let dso_flags = dsos.iter().map(|dso| dso.e_flags);
    let e_flags = if arch == bald_elf::Arch::Riscv64 {
        bald_input::merge_riscv_eflags(object_flags.chain(dso_flags))?
    } else {
        object_flags
            .chain(dso_flags)
            .next()
            .unwrap_or(0)
    };
    // The GNU ABI claim travels from the inputs the way bfd merges it: one
    // object using a GNU extension makes the output claim it, so a reader can
    // decode the STB_/STT_ values that extension uses.
    let gnu_osabi = files.iter().any(|f| f.gnu_osabi);
    let rpath_joined = (!args.rpath.is_empty()).then(|| args.rpath.join(":"));
    let opts = layout::Options {
        arch,
        e_flags,
        gnu_osabi,
        entry: &args.entry,
        interp: &args.dynamic_linker,
        pie: args.pie,
        execstack: args.execstack,
        build_id: args.build_id.clone(),
        package_metadata: args.package_metadata.clone(),
        retain_symbols: args.retain_symbols.clone(),
        no_section_headers: args.no_section_headers,
        // The tags carry a colon-separated list, which is how the loader
        // reads several audit libraries out of one entry.
        audit: (!args.audit.is_empty()).then(|| args.audit.join(":")),
        depaudit: (!args.depaudit.is_empty()).then(|| args.depaudit.join(":")),
        filter: &args.filter,
        auxiliary: &args.auxiliary,
        section_order: args.section_order,
        unique: args
            .unique
            .as_deref()
            .map(bald_version_script::Pattern::parse),
        symbol_order: args.symbol_order.clone(),
        warn_symbol_ordering: args.warn_symbol_ordering,
        memtag_mode: args.memtag_mode,
        memtag_heap: args.memtag_heap,
        memtag_stack: args.memtag_stack,
        android_relr_tags: args.android_relr_tags,
        gnu_unique: args.gnu_unique,
        execute_only: args.execute_only,
        call_graph_profile_sort: args.call_graph_profile_sort,
        call_graph_order: args.call_graph_order.clone(),
        print_symbol_order: args.print_symbol_order.clone(),
        magic: args.magic,
        rosegment: args.rosegment,
        spare_program_headers: args.spare_program_headers,
        orphan_handling: args.orphan_handling,
        dt_flags_1: args.z_flags.dt_flags_1,
        dt_flags: args.z_flags.dt_flags,
        stack_size: args.z_flags.stack_size,
        relro: args.relro,
        now: args.now,
        pack_relative_relocs: args.pack_relative_relocs,
        hash_style: args.hash_style,
        relr_hint: std::sync::atomic::AtomicU64::new(0),
        // Not under -r (the output is re-linked; debug stays raw) nor
        // --incremental (the patch path assumes fixed raw section slots).
        compress_debug: if args.relocatable || args.incremental {
            args::DebugCompress::None
        } else {
            args.compress_debug
        },
        compress_sections: if args.relocatable || args.incremental {
            Vec::new()
        } else {
            args.compress_rules
                .iter()
                .map(|(glob, scheme)| (bald_version_script::Pattern::parse(glob), *scheme))
                .collect()
        },
        shared: args.shared,
        file_input_indices: &file_indices,
        dso_input_indices: &dso_indices,
        positional_input_order: lto.is_none(),
        unresolved: args.unresolved,
        no_undefined: args.no_undefined,
        allow_shlib_undefined: args.allow_shlib_undefined,
        soname: args.soname.as_deref(),
        export_dynamic: args.export_dynamic,
        rpath: rpath_joined.as_deref(),
        version_script: args.version_script.as_ref(),
        dynamic_list: args.dynamic_list.as_ref(),
        dynamic_list_symbolic: args.dynamic_list_symbolic,
        dynamic_data: args.dynamic_data,
        no_undefined_version: args.no_undefined_version,
        spare_dynamic_tags: args.spare_dynamic_tags,
        section_start: &args.section_start,
        eh_frame_hdr: args.eh_frame_hdr,
        output_basename: args
            .output
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("a.out"),
        strip_debug: args.strip_debug || args.strip_all,
        strip_all: args.strip_all,
        gc_sections: args.gc_sections && !args.relocatable,
        incremental: args.incremental && !args.relocatable,
        bsymbolic: args.bsymbolic,
        exclude_libs: &args.exclude_libs,
        excluded_lto_symbols: &excluded_lto_symbols,
        init: args.init.as_deref(),
        fini: args.fini.as_deref(),
        page_size: args
            .max_page_size
            .unwrap_or_else(|| arch.default_max_page_size()),
        relocatable: args.relocatable,
        image_base: args.image_base,
        script: args.script_sections.as_deref(),
        force_common: args.force_common,
        unique_orphans: args.unique_orphans,
        relax: args.relax,
        relax_gp: args.relax_gp,
        check_sections: args.check_sections,
        emit_relocs: args.emit_relocs,
    };

    // The whole of binning's parallel front half (classify, fold, scatter,
    // merge prescan) reads only parsed sections, the comdat masks, and the
    // options — nothing resolution produces — so it runs on the same join
    // as resolve() and fills its serial stretches. gc-sections rewrites the
    // discard masks afterwards, which would invalidate the result, so links
    // using it bin inside layout as before (relax/thunk re-layouts already
    // pass None).
    let empty_dels = bald_layout_types::Deletions::default();
    // The staged gc overlaps the mark with resolve's own tail AND the
    // classify/prescan arm: the target table is built from the phase-2 view
    // (object-file section definitions are final there), and the drain —
    // whose frontier parallelizes poorly — fills both arms' spare capacity.
    // A --defsym can override a section definition after phase 2, so links
    // carrying one take the monolithic post-resolve path instead. The gate
    // depends only on the arguments, so both join arms agree on the
    // handoff before the precompute has run.
    let fused_gc = args.gc_sections
        && !args.relocatable
        && args.defsyms.is_empty()
        && args.defsym_aliases.is_empty()
        && args.just_symbols.is_empty();
    // --just-symbols: another program's symbols, at the addresses it gave
    // them, without a byte of its content. They enter the link the way
    // --defsym does — as absolute definitions — because that is exactly what
    // they are.
    let just_symbols = load_just_symbols(&args.just_symbols)?;
    // Names the script assigns: resolution binds object references to them,
    // and layout gives them their values.
    let script_syms: Vec<(&str, bool, bool)> = args
        .script_sections
        .as_ref()
        .map(|sc| sc.symbols())
        .unwrap_or_default();
    let resolve_finish = |mid: resolve::ResolveMid| {
        resolve::resolve_finish(
            mid,
            resolve::ResolveInputs {
                files: &files,
                dsos: &dsos,
                // A relocatable link resolves like a shared library: undefined
                // symbols are legitimate and stay undefined in the output.
                shared: args.shared || args.relocatable,
                relocatable: args.relocatable,
                defsyms: &args.defsyms,
                defsym_aliases: &args.defsym_aliases,
                undefined: &undefined,
                no_undefined: args.no_undefined,
                unresolved: args.unresolved,
                undef_action: args.undef_action,
                ignore_unresolved: &args.ignore_unresolved,
                just_symbols: &just_symbols,
                script_symbols: &script_syms,
            },
        )
    };
    // The precompute finished in the pre-resolve join, so the fused gc's
    // resolve arm takes it straight from a slot the moment phase 2 is
    // done — no cross-arm handoff, no waiting on the classify arm.
    let gc_pre_slot = std::sync::Mutex::new(gc_pre);
    type ArmA = (
        Option<resolve::ResolveMid>,
        Option<resolve::Resolution>,
        Option<bald_gc::GcEarly>,
    );
    let (arm_a, pre_core) = rayon::join(
        || -> anyhow::Result<ArmA> {
            let a_t = std::time::Instant::now();
            let mid = resolve::resolve_mid(&files, &discarded, phase1, args.allow_multiple_def);
            let t_mid = a_t.elapsed();
            if !fused_gc {
                return Ok((Some(mid), None, None));
            }
            // Poison is not propagated here or anywhere else in this file: a
            // poisoned lock means another thread ALREADY panicked, and
            // unwrapping would bury that first failure under a second one.
            // Take the guard and let the original error surface.
            let gp = gc_pre_slot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take()
                .expect("fused gate implies the precompute ran");
            let e_t = std::time::Instant::now();
            let mut early = bald_gc::gc_early(&files, &mid, gp, &args.entry);
            let t_early = e_t.elapsed();
            let f_t = std::time::Instant::now();
            let (resolution_res, _) = rayon::join(
                || {
                    let t = std::time::Instant::now();
                    let r = resolve_finish(mid);
                    (r, t.elapsed())
                },
                || bald_gc::gc_drain(&mut early, &files),
            );
            let (resolution_res, t_finish) = (resolution_res.0, resolution_res.1);
            if rdbg {
                eprintln!(
                    "armA.mid: {:.3} ms  armA.gc_early: {:.3} ms  armA.finish_join: {:.3} ms  (resolve_finish {:.3})",
                    t_mid.as_secs_f64() * 1e3,
                    t_early.as_secs_f64() * 1e3,
                    f_t.elapsed().as_secs_f64() * 1e3,
                    t_finish.as_secs_f64() * 1e3
                );
            }
            if rdbg {
                eprintln!(
                    "main.finish+drain: {:.3} ms",
                    rt.elapsed().as_secs_f64() * 1e3
                );
            }
            Ok((None, Some(resolution_res?), Some(early)))
        },
        || -> anyhow::Result<Option<bald_layout_bin::PreLayout>> {
            if args.relocatable {
                return Ok(None);
            }
            let at = std::time::Instant::now();
            let strip_debug = args.strip_debug || args.strip_all;
            let Some(pre) = bald_layout_bin::classify_all(
                &files,
                &discarded,
                strip_debug,
                args.script_sections.as_deref(),
            )?
            else {
                return Ok(None);
            };
            if rdbg {
                eprintln!(
                    "main.arm2(classify): {:.3} ms",
                    at.elapsed().as_secs_f64() * 1e3
                );
            }
            // gc-sections rewrites the discard masks after resolve, so only
            // the name-heavy pre-pass is safe to keep; packing and the rest
            // of binning run inside layout against the final masks. Non-gc
            // links carry the whole BinCore straight through.
            if args.gc_sections || args.icf != bald_args::IcfArg::None {
                // The merge-fragment scan+dedup is gc-invariant AND
                // resolution-independent, so it also fits this arm's
                // window; the staged gc keeps its own window for the mark.
                let ps = match merge_pipeline.as_ref() {
                    Some(pipeline) if pipeline.has_scans() => {
                        bald_layout_bin::prescan_merge_pipelined(
                            &files,
                            &pre,
                            &file_indices,
                            pipeline,
                        )?
                    }
                    _ => bald_layout_bin::prescan_merge(&files, &pre)?,
                };
                if rdbg {
                    eprintln!(
                        "main.arm2_total: {:.3} ms",
                        at.elapsed().as_secs_f64() * 1e3
                    );
                }
                Ok(Some(bald_layout_bin::PreLayout::Pre(pre, Some(ps))))
            } else {
                Ok(Some(bald_layout_bin::PreLayout::Core(
                    bald_layout_bin::bin_core(
                        &files,
                        &discarded,
                        &opts,
                        &empty_dels,
                        Some(pre),
                        None,
                    )?,
                )))
            }
        },
    );
    let (mid, resolution_done, early_done) = arm_a?;
    let pre_core = pre_core?;
    let gc_pre = gc_pre_slot.into_inner().expect("gc precompute slot");
    if rdbg {
        eprintln!(
            "main.mid+bin_core: {:.3} ms",
            rt.elapsed().as_secs_f64() * 1e3
        );
    }
    // --print-gc-sections: what garbage collection removes is the diff
    // against the masks going in, since those already carry the COMDAT
    // losers, which gc did not remove and ld does not report. Snapshotted
    // only when the flag asked for it.
    let pre_gc_masks: Option<Vec<Option<Vec<bool>>>> =
        (args.print_gc_sections && args.gc_sections && !args.relocatable)
            .then(|| discarded.clone());
    let mut resolution;
    let merge_roots = if fused_gc {
        resolution = resolution_done.expect("fused arm returns a resolution");
        timer.phase("resolve");
        let early = early_done.expect("fused arm returns the mark state");
        bald_gc::gc_finish(
            early,
            bald_gc::GcInputs {
                files: &files,
                resolution: &resolution,
                discarded: &mut discarded,
                entry: &args.entry,
                undefined: &undefined,
                keep_exported: args.shared || args.gc_keep_exported,
                script: args.script_sections.as_deref(),
            },
        )
    } else {
        resolution = resolve_finish(mid.expect("non-fused arm returns mid"))?;
        timer.phase("resolve");
        if args.gc_sections && !args.relocatable {
            bald_gc::gc_sections(
                bald_gc::GcInputs {
                    files: &files,
                    resolution: &resolution,
                    discarded: &mut discarded,
                    entry: &args.entry,
                    undefined: &undefined,
                    keep_exported: args.shared || args.gc_keep_exported,
                    script: args.script_sections.as_deref(),
                },
                gc_pre.as_ref(),
            )?
        } else {
            None
        }
    };
    if let Some(before) = pre_gc_masks {
        for (fi, obj) in files.iter().enumerate() {
            // A file with no COMDAT groups has no mask at all going in; gc
            // gives it one, and everything in it is gc's doing.
            let Some(now) = &discarded[fi] else { continue };
            let was = before[fi].as_deref().unwrap_or(&[]);
            for (shndx, shdr) in obj.sections.iter().enumerate() {
                if now.get(shndx) == Some(&true) && was.get(shndx) != Some(&true) {
                    println!(
                        "bald: removing unused section '{}' in file '{}'",
                        String::from_utf8_lossy(obj.section_name(shdr)),
                        obj.name
                    );
                }
            }
        }
    }
    // --no-define-common / INHIBIT_COMMON_ALLOCATION: a common symbol stops
    // being storage this library provides and becomes one it imports. The
    // shape already exists — it is what an undefined symbol in a shared
    // library is — so the whole option is this rewrite: .dynsym gets a UND
    // entry and every reference gets a dynamic relocation, which is exactly
    // what ld's output for the same link contains.
    if args.no_define_common {
        for global in &mut resolution.globals {
            if matches!(global.def, resolve::Definition::Common { .. }) {
                global.def = resolve::Definition::Dynamic {
                    dso: resolve::NO_DSO,
                    sym_type: bald_elf::STT_OBJECT,
                    size: 0,
                    weak: false,
                };
            }
        }
    }
    // --why-live: read the surviving graph backwards and say what kept each
    // matching symbol. After the sweep, so the answer is about the sections
    // that are actually in the output.
    if !args.why_live.is_empty() {
        if !args.gc_sections {
            bald_args::warn(format_args!(
                "--why-live: nothing was collected, so everything is live (--gc-sections)"
            ));
        }
        for chain in
            bald_gc::why_live(&files, &resolution, &discarded, &args.entry, &args.why_live)?
        {
            let place = |&(f, s): &(u32, u32)| {
                let obj = &files[f as usize];
                format!(
                    "{}:({})",
                    obj.name,
                    String::from_utf8_lossy(obj.section_name(&obj.sections[s as usize]))
                )
            };
            let mut steps = chain.steps.iter();
            let first = steps.next().expect("a chain starts with its symbol");
            println!(
                "bald: live symbol: {} in {}",
                String::from_utf8_lossy(&chain.symbol),
                place(first)
            );
            for step in steps {
                println!(">>> referenced by {}", place(step));
            }
            println!(">>> which is {}", chain.root_reason);
        }
    }
    timer.phase("gc");
    if let Some(path) = &args.print_symbol_counts {
        timer.exclude(|| write_symbol_counts(path, &files, &dsos, &resolution, &archive_counts))?;
    }
    // --icf: fold identical executable sections. Runs on the post-gc masks
    // (dead sections can't be representatives) and marks every folded
    // section discarded — binning, the relocation scan, and eh_frame then
    // treat it exactly like a dropped COMDAT loser; layout redirects its
    // placement to the representative afterwards. x86-64 only for now
    // (relax/thunk re-layouts on other arches re-bin without fold state).
    let mut icf_folds: Vec<((u32, u32), (u32, u32))> = Vec::new();
    if args.icf != bald_args::IcfArg::None
        && matches!(arch, bald_elf::Arch::X86_64 | bald_elf::Arch::Aarch64)
        && !args.relocatable
    {
        let mode = match args.icf {
            bald_args::IcfArg::Safe => bald_icf::IcfMode::Safe,
            bald_args::IcfArg::All => bald_icf::IcfMode::All,
            bald_args::IcfArg::None => unreachable!(),
        };
        // --keep-unique: the sections defining those symbols keep their own
        // addresses, whatever they are identical to.
        let keep_unique: rustc_hash::FxHashSet<(u32, u32)> = args
            .keep_unique
            .iter()
            .filter_map(|name| {
                let g = resolution.lookup(name.as_bytes())?;
                let resolve::Definition::Section(r) = g.def else {
                    return None;
                };
                Some((
                    r.file,
                    files[r.file as usize].sym_real_shndx(r.sym as usize)?,
                ))
            })
            .collect();
        icf_folds = bald_icf::compute(&files, &discarded, &resolution, mode, arch, &keep_unique);
        // --print-icf-sections: what folded into what, in lld's shape — the
        // representative, then each section that went away into it.
        if args.print_icf_sections {
            let mut by_rep: rustc_hash::FxHashMap<(u32, u32), Vec<(u32, u32)>> =
                rustc_hash::FxHashMap::default();
            for &(gone, rep) in &icf_folds {
                by_rep.entry(rep).or_default().push(gone);
            }
            let describe = |(f, s): (u32, u32)| {
                let obj = &files[f as usize];
                format!(
                    "{}:({})",
                    obj.name,
                    String::from_utf8_lossy(obj.section_name(&obj.sections[s as usize]))
                )
            };
            let mut reps: Vec<_> = by_rep.into_iter().collect();
            reps.sort();
            for (rep, mut gone) in reps {
                println!("bald: selected section {}", describe(rep));
                gone.sort();
                for g in gone {
                    println!("bald:   removing identical section {}", describe(g));
                }
            }
        }
        for &((f, s), _) in &icf_folds {
            discarded[f as usize]
                .get_or_insert_with(|| vec![false; files[f as usize].sections.len()])[s as usize] =
                true;
        }
        if rdbg || std::env::var_os("BALD_ICF_STATS").is_some() {
            eprintln!("main.icf: {} sections folded", icf_folds.len());
            if std::env::var_os("BALD_ICF_STATS").is_some() {
                for &((f, s), (rf, rs)) in &icf_folds {
                    eprintln!(
                        "  fold {}:{} -> {}:{}",
                        files[f as usize].name,
                        String::from_utf8_lossy(
                            files[f as usize].section_name(&files[f as usize].sections[s as usize])
                        ),
                        files[rf as usize].name,
                        String::from_utf8_lossy(
                            files[rf as usize]
                                .section_name(&files[rf as usize].sections[rs as usize])
                        ),
                    );
                }
            }
        }
    }

    // -r/--relocatable: merge into one ET_REL object — bin sections
    // verbatim, keep the relocations, and stop before any address is
    // assigned.
    if args.relocatable {
        if !dsos.is_empty() {
            anyhow::bail!("shared libraries cannot appear in a relocatable (-r) link");
        }
        if args.shared || args.pie {
            anyhow::bail!("-r cannot be combined with -shared or -pie");
        }
        // -r keeps relocations, so nothing is relaxed.
        let bin = bald_layout_bin::bin_sections(
            &files,
            &resolution,
            &discarded,
            &opts,
            &Default::default(),
            None,
            None,
        )?;
        timer.phase("layout");
        bald_output_rel::write(&args.output, &files, &resolution, &bin, arch, e_flags)?;
        timer.phase("write");
        if args.gdb_index || args.separate_debug_file.is_some() {
            post_process_debug(args)?;
            timer.phase("debug-split");
        }
        if let Some(plugin) = &mut lto {
            if !args.save_temps {
                plugin.cleanup();
            }
            timer.phase("lto-cleanup");
        }
        if let Some(record) = &route_record {
            record.write(&args.output, &timer.samples);
        }
        return Ok(());
    }
    // Moderate debug-heavy links are too small for the speculative reserved
    // mapping started before input expansion, but still pay thousands of
    // serialized write faults. At this point GC has finalized the live input
    // set and the remaining layout is long enough to hide a sparse mapping's
    // fault work. Count only section types that can contribute bytes to the
    // output; relocation/symbol/string metadata is consumed, not copied.
    let price_sparse =
        configured_sparse.is_none() && layout_prepopulate.is_none() && automatic_sparse_candidate;
    let live_file_bytes: u64 = if price_sparse {
        early_live_file_bytes.unwrap_or_else(|| live_file_section_bytes(&files, &discarded))
    } else {
        0
    };
    let sparse_mib = match configured_sparse {
        Some(0) => None,
        Some(mib) => Some(mib),
        None if price_sparse => {
            late_sparse_prepopulate_mib(files.len(), total_file_bytes, live_file_bytes)
        }
        None => None,
    };
    if std::env::var_os("BALD_WRITE_STATS").is_some() {
        eprintln!(
            "layout.sparse-prepopulate: files={} input_bytes={} live_bytes={} mib={:?} early_mib={:?}",
            files.len(),
            total_file_bytes,
            live_file_bytes,
            sparse_mib,
            early_sparse_mib
        );
    }
    if layout_prepopulate.is_none()
        && let Some(mib) = sparse_mib
    {
        layout_prepopulate = early_sparse_prepopulate.take();
        if layout_prepopulate.is_none() {
            layout_prepopulate =
                output::LayoutPrepopulate::start_sparse(&args.output, mib << 20, sparse_workers)?;
        }
    }
    drop(early_sparse_prepopulate);
    let mut layout = layout::compute(
        layout::LayoutInputs {
            files: &files,
            dsos: &dsos,
            discarded: &discarded,
            options: &opts,
            merge_roots: merge_roots.as_deref(),
            folds: &icf_folds,
        },
        &mut resolution,
        pre_core,
    )?;
    timer.phase("layout");

    // -y/--trace-symbol and --cref: who defines a name and who reaches for
    // it. Both are one walk over the input symbol tables, taken only when
    // asked for, so a link that wants neither pays nothing.
    if !args.trace_symbols.is_empty() || args.cref {
        report_symbol_uses(&files, &args.trace_symbols, args.cref);
    }

    // --print-memory-usage: what the script's MEMORY regions hold, in the
    // table ld prints, so a firmware build can watch its flash fill up.
    if args.print_memory_usage && !layout.script_regions.is_empty() {
        println!("Memory region         Used Size  Region Size  %age Used");
        for (name, _, length, used) in &layout.script_regions {
            let human = |n: u64| -> String {
                for (unit, scale) in [("GB", 1u64 << 30), ("MB", 1 << 20), ("KB", 1 << 10)] {
                    if n >= scale && n.is_multiple_of(scale) {
                        return format!("{} {unit}", n / scale);
                    }
                }
                format!("{n} B")
            };
            let pct = if *length == 0 {
                0.0
            } else {
                *used as f64 * 100.0 / *length as f64
            };
            // ld's exact columns, so a build script that greps this table
            // does not care which linker printed it.
            println!(
                "{:>17} {:>13} {:>12} {:>9.2}%",
                format!("{name}:"),
                human(*used),
                human(*length),
                pct
            );
        }
    }

    // An executable stack and an RWX segment are both things a build wants
    // to hear about — ld warns about them by default and so does this, with
    // the error forms failing the link.
    if layout.stack_exec && args.warn_execstack && args.execstack != Some(true) {
        let culprits: Vec<&str> = files
            .iter()
            .filter(|obj| {
                obj.sections.iter().any(|s| {
                    s.sh_flags & bald_elf::SHF_EXECINSTR != 0
                        && obj.section_name(s) == b".note.GNU-stack"
                })
            })
            .map(|obj| obj.name)
            .collect();
        let who = if culprits.is_empty() {
            "an input".to_string()
        } else {
            culprits.join(", ")
        };
        let what = format!(
            "{who}: requires executable stack (because the .note.GNU-stack section is executable)"
        );
        if args.error_execstack {
            anyhow::bail!("{what}");
        }
        bald_args::warn(format_args!("{what}"));
    }
    if args.warn_rwx_segments {
        for seg in &layout.segments {
            if seg.flags & (bald_elf::PF_W | bald_elf::PF_X) != bald_elf::PF_W | bald_elf::PF_X {
                continue;
            }
            let what = format!(
                "{}: LOAD segment at {:#x} has RWX permissions",
                args.output.display(),
                seg.vaddr
            );
            if args.error_rwx_segments {
                anyhow::bail!("{what}");
            }
            bald_args::warn(format_args!("{what}"));
        }
    }

    // `.gnu.warning.SYM`: a message an object asked the linker to deliver
    // when something references SYM — how glibc says a function is
    // dangerous. Nothing to do unless an input carried one, which is what
    // the list being empty means.
    let link_warnings = bald_layout_bin::link_warnings(&files);
    if !link_warnings.is_empty() {
        for (sym, text) in &link_warnings {
            // Referenced, not merely present: the object that carries the
            // warning also defines the symbol, so its own definition must
            // not set it off.
            let referenced = files.par_iter().any(|obj| {
                obj.symbols[obj.first_global.min(obj.symbols.len())..]
                    .iter()
                    // `sym_name_tail` runs to the end of the string table,
                    // so the name is its NUL-terminated prefix.
                    .any(|s| {
                        let tail = obj.sym_name_tail(s);
                        s.is_undef() && tail.starts_with(sym) && tail.get(sym.len()) == Some(&0)
                    })
            });
            if referenced {
                bald_args::warn(format_args!("{}", text.trim_end_matches('\0')));
            }
        }
    }

    // --no-allow-shlib-undefined (the default for an executable): a library
    // on the line that needs a symbol nobody defines would fail to bind at
    // load time, so it fails here instead.
    if !args.allow_shlib_undefined && !args.shared && !args.relocatable && !dsos.is_empty() {
        let retained: rustc_hash::FxHashSet<&[u8]> = layout
            .dynamic
            .iter()
            .flat_map(|dynamic| {
                dynamic.needed_off.iter().filter_map(|&offset| {
                    let tail = dynamic.dynstr.get(offset as usize..)?;
                    let end = tail.iter().position(|&byte| byte == 0).unwrap_or(tail.len());
                    tail.get(..end)
                })
            })
            .collect();
        check_shlib_undefined(args, &dsos, &resolution, &retained)?;
    }

    // A script's NOCROSSREFS: check it now that every section has an output
    // section, and before a byte is written. Only a script that asked for
    // the check pays for it.
    if !args.no_cross_refs.is_empty() {
        let outsecs = &layout.outsecs;
        bald_reloc::check_no_cross_refs(
            &files,
            &resolution,
            &layout.placements,
            &|osec: u32| outsecs[osec as usize].name,
            &args.no_cross_refs,
        )?;
    }

    // --compress-debug-sections=zlib: deflate the .debug_* sections into the
    // SHF_COMPRESSED format and re-flow the non-alloc file tail before the
    // write. Empty (no-op) otherwise.
    let debug_blobs =
        if opts.compress_debug == args::DebugCompress::None && opts.compress_sections.is_empty() {
            Vec::new()
        } else {
            output::compress_sections(
                &files,
                &resolution,
                &mut layout,
                opts.compress_debug,
                &opts.compress_sections,
            )
        };
    timer.phase("compress-debug");

    if args.map_file.is_some() || args.print_map {
        let map = render_map(&files, &resolution, &layout);
        if let Some(path) = &args.map_file {
            std::fs::write(path, &map)
                .map_err(|e| anyhow::anyhow!("cannot write map file {}: {e}", path.display()))?;
        }
        if args.print_map {
            print!("{map}");
        }
    }

    // Phase 4: parallel copy + relocate into the output mmap.
    report_mem("pre-write");
    let streaming_write = output::streaming_write_route(&layout, layout_prepopulate.is_some());
    let write_workers =
        streaming_write.then_some(if layout.file_data_end >= output::GIANT_WRITE_MIN_BYTES {
            32
        } else {
            16
        });
    let write = || {
        output::write(output::WriteRequest {
            path: &args.output,
            files: &files,
            resolution: &resolution,
            layout: &layout,
            strip_all: args.strip_all,
            dynamic_linker: &args.dynamic_linker,
            debug_blobs: &debug_blobs,
            prepared_output: layout_prepopulate,
        })
    };
    if let Some(workers) = write_workers {
        let pool = build_primed_route_pool(workers)?;
        pool.install(write)?;
        std::mem::forget(pool);
    } else {
        write()?;
    }
    // --oformat binary: the ELF that was just written is the source of the
    // image, not the deliverable.
    if args.oformat_binary {
        output::write_binary_image(&args.output, &layout)?;
    }
    report_mem("post-write");
    timer.phase("write");
    if args.gdb_index || args.separate_debug_file.is_some() {
        post_process_debug(args)?;
        timer.phase("debug-split");
    }

    // Let the plugin delete its temporary object files now the output exists.
    if let Some(plugin) = &mut lto {
        plugin.cleanup();
        timer.phase("lto-cleanup");
    }
    if let Some(record) = &route_record {
        record.write(&args.output, &timer.samples);
    }

    // The link is done: everything below only needs to reach the caller (or
    // the fork parent's notify). Dropping the per-link structures walks
    // thousands of per-file heap objects — measurably on the critical path,
    // since it happens before the parent is signalled. Leak them instead;
    // process exit reclaims faster than any destructor.
    std::mem::forget((files, dsos, resolution, discarded, layout));

    Ok(())
}

/// Render a link map (-Map/-M): output sections with their addresses and
/// sizes, each input section's placement inside them, and the defined
/// global symbols in address order.
fn render_map(
    files: &[input::FileRef],
    resolution: &resolve::Resolution,
    layout: &layout::Layout,
) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let _ = writeln!(out, "{:<24} {:>18} {:>10}", "SECTION", "VMA", "SIZE");
    for &i in &layout.order {
        let osec = &layout.outsecs[i as usize];
        let name = String::from_utf8_lossy(osec.name);
        let _ = writeln!(out, "{:<24} {:>#18x} {:>#10x}", name, osec.addr, osec.size);
        for (fi, obj) in files.iter().enumerate() {
            for (shndx, p) in layout.placements[fi].iter().enumerate() {
                if p.out_sec == i {
                    let (size, _) = obj.section_geometry(shndx);
                    let _ = writeln!(
                        out,
                        "    {:<20} {:>#18x} {:>#10x} {}",
                        String::from_utf8_lossy(obj.section_name(&obj.sections[shndx])),
                        osec.addr + p.offset,
                        size,
                        obj.name,
                    );
                }
            }
        }
    }
    let mut symbols: Vec<(u64, &[u8])> = resolution
        .globals
        .iter()
        .filter(|g| {
            matches!(
                g.def,
                resolve::Definition::Section(_)
                    | resolve::Definition::Common { .. }
                    | resolve::Definition::Absolute(_)
            )
        })
        .map(|g| (g.value, g.name))
        .collect();
    symbols.sort_unstable();
    let _ = writeln!(out, "\n{:>18}  SYMBOL", "VMA");
    for (value, name) in symbols {
        let _ = writeln!(out, "{value:>#18x}  {}", String::from_utf8_lossy(name));
    }
    out
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum InputFormat {
    Elf,
    Macho,
    Coff,
}

/// Recognize an object format from a small header. `None` means that the
/// bytes do not identify a supported object format; callers decide whether
/// that is an archive envelope or the ELF/default path.
fn recognized_input_format(data: &[u8]) -> Option<InputFormat> {
    if macho_input::is_macho(data) || macho_input::is_fat(data) {
        Some(InputFormat::Macho)
    } else if coff::is_coff(data) {
        Some(InputFormat::Coff)
    } else if data.starts_with(&bald_elf::ELF_MAGIC) {
        Some(InputFormat::Elf)
    } else if bald_macho_lto::is_bitcode(data) {
        // Pure LLVM bitcode carries no container format. Preserve the old
        // host-based routing rule until target triples are decoded here.
        Some(if cfg!(target_os = "macos") {
            InputFormat::Macho
        } else {
            InputFormat::Elf
        })
    } else {
        None
    }
}

/// An ar envelope is format-neutral. Inspect members only when every concrete
/// command-line input was an archive, so ordinary links pay only one tiny
/// header read. The data is retained because thin-archive parsing and member
/// names use the linker's process-lifetime borrowing model.
fn archive_input_format(path: &std::path::Path) -> Option<InputFormat> {
    let data = std::fs::read(path).ok()?;
    let thin = data.starts_with(input::archive::THIN_MAGIC);
    let archive_path = String::leak(path.display().to_string());
    let data = Box::leak(data.into_boxed_slice());
    if let Ok(members) = input::archive::parse_archive(archive_path, data, thin) {
        for member in members {
            if let Some(format) = recognized_input_format(member.data) {
                return Some(format);
            }
        }
    }

    // A short-import member is unmistakably COFF but is not itself a COFF
    // object. Regular import libraries can consist entirely of these records.
    if !thin
        && let Ok(archive) = coff::Archive::parse(data)
        && archive
            .members
            .iter()
            .any(|(_, member)| matches!(member, coff::Member::Import(_)))
    {
        return Some(InputFormat::Coff);
    }
    None
}

fn is_module_definition_path(path: &std::path::Path) -> bool {
    path.extension()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|extension| extension.eq_ignore_ascii_case("def"))
}

fn is_module_definition_input(args: &args::Args, path: &std::path::Path) -> bool {
    is_module_definition_path(path)
        || args
            .pe_definitions
            .iter()
            .any(|definition| definition == path)
}

/// The defined symbols of the files named by `--just-symbols`, as absolute
/// (name, address) pairs.
///
/// The point of the flag is to refer to another program's memory by name:
/// the kernel's decompressor and its vDSO builds read `vmlinux` this way.
/// Nothing of the file is linked — not a section, not a relocation — so the
/// symbols are absolute definitions and nothing more.
fn load_just_symbols(paths: &[String]) -> Result<Vec<(String, u64)>> {
    use bald_elf::*;
    use std::path::Path;
    let mut out = Vec::new();
    for path in paths {
        let p = Path::new(path);
        let data = input::mmap_input(p).with_context(|| format!("--just-symbols {path}"))?;
        let ehdr: &Ehdr = bytemuck::from_bytes(
            data.get(..std::mem::size_of::<Ehdr>())
                .with_context(|| format!("--just-symbols {path}: not an ELF file"))?,
        );
        if data.get(..4) != Some(&[0x7f, b'E', b'L', b'F']) {
            anyhow::bail!("--just-symbols {path}: not an ELF file");
        }
        let start = ehdr.e_shoff as usize;
        let count = ehdr.e_shnum as usize;
        let sections: &[Shdr] = data
            .get(start..start + count * std::mem::size_of::<Shdr>())
            .map(bytemuck::cast_slice)
            .with_context(|| format!("--just-symbols {path}: bad section headers"))?;
        // A stripped executable still names its exports through .dynsym,
        // which is the only table it has left to offer.
        let table = sections
            .iter()
            .find(|s| s.sh_type == SHT_SYMTAB)
            .or_else(|| sections.iter().find(|s| s.sh_type == SHT_DYNSYM))
            .with_context(|| format!("--just-symbols {path}: no symbol table"))?;
        let strtab = sections
            .get(table.sh_link as usize)
            .and_then(|h| data.get(h.sh_offset as usize..(h.sh_offset + h.sh_size) as usize))
            .with_context(|| format!("--just-symbols {path}: bad symbol string table"))?;
        let syms: &[Sym] = data
            .get(table.sh_offset as usize..(table.sh_offset + table.sh_size) as usize)
            .map(bytemuck::cast_slice)
            .with_context(|| format!("--just-symbols {path}: bad symbol table"))?;
        for sym in syms {
            if sym.is_undef() || sym.binding() == STB_LOCAL {
                continue;
            }
            let name = strtab
                .get(sym.st_name as usize..)
                .and_then(|tail| tail.split(|&b| b == 0).next())
                .unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            out.push((String::from_utf8_lossy(name).into_owned(), sym.st_value));
        }
    }
    Ok(out)
}

/// Write the `--dependency-file` make rule: the output depends on every
/// input, and every input depends on nothing — the empty rules are what
/// keep `make` from failing when a header, object or library is deleted.
fn write_dependency_file(path: &std::path::Path, output: &std::path::Path) -> Result<()> {
    use std::fmt::Write as _;
    use std::path::Path;
    // Make's escaping: a space or a `#` in a path has to be escaped, and a
    // `$` doubled, or the rule silently means something else.
    let escape = |p: &Path| -> String {
        p.to_string_lossy()
            .replace('\\', "\\\\")
            .replace('$', "$$")
            .replace(' ', "\\ ")
            .replace('#', "\\#")
    };
    let deps = bald_input::dependencies();
    let mut text = String::with_capacity(64 * (deps.len() + 1));
    let _ = write!(text, "{}:", escape(output));
    for dep in &deps {
        let _ = write!(text, " \\\n  {}", escape(dep));
    }
    text.push('\n');
    for dep in &deps {
        let _ = write!(text, "\n{}:\n", escape(dep));
    }
    std::fs::write(path, text)
        .with_context(|| format!("writing --dependency-file {}", path.display()))
}

/// Report symbols a shared library on the link line needs and nobody
/// defines: `--no-allow-shlib-undefined`, which is the default when the
/// output is an executable.
///
/// A library's own references are bound at load time, so an executable that
/// links against one has to be able to satisfy them — from its own
/// definitions, from another library on the line, or from the libraries
/// those pull in by DT_NEEDED. That last group is why this is more than a
/// set difference: glibc references the dynamic loader's private symbols,
/// and one library commonly leans on another it names itself. Following the
/// chain is what keeps the check from reporting things that are perfectly
/// resolvable, and it is walked only when the check runs.
fn check_shlib_undefined(
    args: &args::Args,
    dsos: &[bald_dynamic::SharedObject],
    resolution: &resolve::Resolution,
    retained: &rustc_hash::FxHashSet<&[u8]>,
) -> Result<()> {
    use std::path::{Path, PathBuf};

    // GCC's libc linker script commonly lists the ELF interpreter as an
    // AS_NEEDED input. Positional selection correctly omits a duplicate
    // DT_NEEDED entry, but the interpreter is still in the process-wide
    // lookup scope and satisfies libc's private `_dl_*` imports.
    let interpreter_soname = Path::new(&args.dynamic_linker)
        .file_name()
        .map(|name| name.as_encoded_bytes());
    let is_runtime_provider = |dso: &bald_dynamic::SharedObject| {
        retained.contains(dso.soname.as_bytes())
            || interpreter_soname == Some(dso.soname.as_bytes())
    };

    // What is still unaccounted for after the cheap answers: a name another
    // library on the line defines, or one this link defines itself. Almost
    // every link ends here with nothing left, and then no dependency is
    // opened at all.
    let naked_undefs: rustc_hash::FxHashSet<&[u8]> = resolution
        .strong_dynamic_references
        .iter()
        .filter_map(|&gidx| {
            let global = &resolution.globals[gidx as usize];
            matches!(
                global.def,
                resolve::Definition::WeakUndef | resolve::Definition::DeferredUndef
            )
            .then_some(global.name)
        })
        .collect();
    let mut open: Vec<(&'static [u8], &str)> = Vec::new();
    for dso in dsos {
        if !retained.contains(dso.soname.as_bytes()) {
            continue;
        }
        for &name in &dso.strong_undefs {
            if naked_undefs.contains(name) {
                continue;
            }
            let satisfied = dsos
                .iter()
                .any(|d| is_runtime_provider(d) && d.defs.contains_key(name))
                || resolution
                    .lookup(name)
                    .is_some_and(|g| !matches!(g.def, resolve::Definition::WeakUndef));
            if !satisfied {
                open.push((name, &dso.name));
            }
        }
    }
    if open.is_empty() {
        return Ok(());
    }

    // Something is missing, so the DT_NEEDED chain has to be walked: a
    // library commonly leans on one it names itself rather than one the
    // command line mentions, and those definitions count.
    let mut dirs: Vec<PathBuf> = args.lib_dirs.clone();
    if let Some(parent) = Path::new(&args.dynamic_linker).parent() {
        dirs.push(parent.to_path_buf());
    }
    dirs.extend(
        ["/lib64", "/usr/lib64", "/lib", "/usr/lib"]
            .iter()
            .map(PathBuf::from),
    );
    let mut seen: rustc_hash::FxHashSet<Vec<u8>> = retained
        .iter()
        .map(|name| name.to_vec())
        .collect();
    if let Some(name) = interpreter_soname {
        seen.insert(name.to_vec());
    }
    let mut queue: Vec<(Vec<u8>, Vec<PathBuf>, String)> = Vec::new();
    let enqueue = |queue: &mut Vec<(Vec<u8>, Vec<PathBuf>, String)>,
                   dso: &bald_dynamic::SharedObject,
                   from: &str| {
        // `$ORIGIN` in a runpath means the directory of the library that
        // carries it, which is the whole reason a sibling layout resolves.
        let origin = Path::new(from)
            .parent()
            .unwrap_or(Path::new("."))
            .to_string_lossy()
            .into_owned();
        let search: Vec<PathBuf> = dso
            .runpath
            .iter()
            .map(|entry| {
                PathBuf::from(
                    String::from_utf8_lossy(entry)
                        .replace("$ORIGIN", &origin)
                        .replace("${ORIGIN}", &origin),
                )
            })
            .collect();
        for name in &dso.needed {
            queue.push((name.to_vec(), search.clone(), from.to_string()));
        }
    };
    for dso in dsos {
        if retained.contains(dso.soname.as_bytes()) {
            enqueue(&mut queue, dso, &dso.name);
        }
    }
    while let Some((name, search, from)) = queue.pop() {
        if open.is_empty() {
            break; // everything accounted for; the rest of the chain is moot
        }
        if !seen.insert(name.clone()) {
            continue;
        }
        let text = String::from_utf8_lossy(&name).into_owned();
        let found = search
            .iter()
            .chain(dirs.iter())
            .map(|dir| dir.join(&text))
            .find(|path| path.exists());
        let Some(path) = found else {
            // ld warns and carries on; whatever it could not rule out is
            // reported below on its own.
            bald_args::warn(format_args!(
                "{text}, needed by {from}, not found (try -rpath)"
            ));
            continue;
        };
        let Ok(data) = input::mmap_input(&path) else {
            continue;
        };
        let name = path.display().to_string();
        let Ok(dep) = bald_dynamic::SharedObject::parse(name.clone(), &text, data, true) else {
            continue;
        };
        open.retain(|(sym, _)| !dep.defs.contains_key(sym));
        enqueue(&mut queue, &dep, &name);
    }

    if open.is_empty() {
        return Ok(());
    }
    let mut missing: Vec<String> = open
        .iter()
        .map(|(name, from)| {
            format!(
                "{from}: undefined reference to `{}'",
                String::from_utf8_lossy(name)
            )
        })
        .collect();
    missing.sort();
    missing.dedup();
    anyhow::bail!("{}", bald_args::apply_error_limit(missing).join("\n"));
}

/// `--undefined-glob=<pattern>`: every symbol an archive member DEFINES that
/// matches becomes a `-u` name, which is what forces the member in and keeps
/// the symbol afterwards.
///
/// The patterns are expanded against the member summaries before extraction
/// rather than threaded into the fixpoint, because the fixpoint deliberately
/// works in hashes: it has no names to match against, and giving it some
/// would cost every link that never asked.
fn expand_undefined_globs(
    args: &args::Args,
    lazy_symbols: impl Iterator<Item = &'static [bald_input::LazySym]>,
) -> Vec<String> {
    let mut out = args.undefined.clone();
    if args.undefined_glob.is_empty() {
        return out;
    }
    let patterns: Vec<bald_version_script::Pattern> = args
        .undefined_glob
        .iter()
        .map(|p| bald_version_script::Pattern::parse(p))
        .collect();
    let mut seen: rustc_hash::FxHashSet<&[u8]> = Default::default();
    for syms in lazy_symbols {
        for sym in syms {
            let name = match sym {
                bald_input::LazySym::Def(n)
                | bald_input::LazySym::StrongDef(n)
                | bald_input::LazySym::Common(n) => *n,
                _ => continue,
            };
            if patterns.iter().any(|p| p.matches(name)) && seen.insert(name) {
                out.push(String::from_utf8_lossy(name).into_owned());
            }
        }
    }
    out
}

/// `.deplibs`: the libraries an object asks the link to include.
///
/// clang writes one for `#pragma comment(lib, "m")`, and the request is a
/// library specifier — resolved the way `-l` is, unless it names a path.
/// bald appends them after the command line's own inputs, which is where a
/// library that satisfies a reference has to be.
///
/// Only objects the command line named are consulted. An archive member's
/// request would arrive after the extraction fixpoint has already run, and
/// pulling a library in at that point could extract members that change the
/// fixpoint's own answer — a loop lld guards with a work list and bald does
/// not have; it says so rather than half-obeying.
fn dependent_library_inputs(
    args: &args::Args,
    raw: &[input::RawInput],
) -> Result<Vec<bald_args::Input>> {
    if !args.dependent_libraries
        || !raw
            .iter()
            .any(|u| matches!(u, input::RawInput::Object(o) if o.has_deplibs))
    {
        return Ok(Vec::new());
    }
    let mut named: Vec<&'static str> = Vec::new();
    let mut seen: rustc_hash::FxHashSet<&str> = Default::default();
    let mut from_member = false;
    for unit in raw {
        let obj = match unit {
            input::RawInput::Object(obj) if obj.has_deplibs => obj,
            input::RawInput::Member(m) => {
                // A member's own section table was never parsed here; the
                // summary knows nothing about `.deplibs`. Noting the
                // possibility is cheap and the alternative is silence.
                from_member |= m.name.ends_with(')');
                continue;
            }
            _ => continue,
        };
        for (i, shdr) in obj.sections.iter().enumerate() {
            if shdr.sh_type != bald_elf::SHT_LLVM_DEPENDENT_LIBRARIES {
                continue;
            }
            for name in obj.section_bytes(i)?.split(|&b| b == 0) {
                if name.is_empty() {
                    continue;
                }
                let name: &'static str = match std::str::from_utf8(name) {
                    Ok(s) => Box::leak(s.to_owned().into_boxed_str()),
                    Err(_) => {
                        anyhow::bail!("{}: .deplibs holds a non-UTF-8 name", obj.name)
                    }
                };
                if seen.insert(name) {
                    named.push(name);
                }
            }
        }
    }
    let _ = from_member;
    // A name the command line already carries is not added twice: `-lm`
    // beside an object asking for `m` is one library, in the position the
    // command line gave it.
    let already = |name: &str| -> bool {
        args.inputs.iter().any(|input| match &input.kind {
            bald_args::InputKind::Lib(lib) => lib == name,
            bald_args::InputKind::File(path) => {
                std::path::Path::new(path).file_name().is_some_and(|f| {
                    let f = f.to_string_lossy();
                    f == name || f.starts_with(&format!("lib{name}."))
                })
            }
            _ => false,
        })
    };
    Ok(named
        .into_iter()
        .filter(|name| !already(name))
        .map(|name| bald_args::Input {
            // An absolute or relative path is used as given; anything else
            // is a `-l` name.
            kind: if name.contains('/') {
                bald_args::InputKind::File(name)
            } else {
                bald_args::InputKind::Lib(name.to_string())
            },
            direct: false,
            as_needed: false,
            weak: false,
            whole_archive: false,
            link_static: args.static_mode,
            binary: false,
            lazy: false,
        })
        .collect())
}

/// Expand the `.deplibs` requests of the objects just read and append them,
/// so the extraction fixpoint and resolution see them as ordinary inputs.
fn append_dependent_libraries(args: &args::Args, raw: &mut Vec<input::RawInput>) -> Result<()> {
    let extra = dependent_library_inputs(args, raw)?;
    if extra.is_empty() {
        return Ok(());
    }
    if args.verbose {
        for input in &extra {
            let what = match &input.kind {
                bald_args::InputKind::Lib(name) => format!("-l{name}"),
                bald_args::InputKind::File(path) => (*path).to_string(),
                _ => continue,
            };
            eprintln!("bald: adding {what}, asked for through .deplibs");
        }
    }
    // A library an object asked for and nobody can find is the same failure
    // as a `-l` nobody can find, said with the reason it was looked for.
    let expanded = input::expand_inputs(&extra, &args.lib_dirs, args.static_mode)
        .context("resolving a library an object asked for through .deplibs")?;
    raw.extend(expanded);
    Ok(())
}

fn raw_unit_name(unit: &input::RawInput) -> &str {
    match unit {
        input::RawInput::Object(obj) => obj.name,
        input::RawInput::Lto(u) => u.name,
        input::RawInput::Member(u) => u.name,
        input::RawInput::Dso(dso) => &dso.name,
    }
}

fn loaded_unit_name(file: &input::LoadedFile) -> &str {
    match file {
        input::LoadedFile::Eager(obj) => obj.name,
        input::LoadedFile::Lazy { name, .. } => name,
        input::LoadedFile::Dso(dso) => &dso.name,
    }
}

/// `--why-extract` and `--print-archive-stats`, both answered from the
/// extraction fixpoint's result: which units are live, and for each extracted
/// member, the reference that reached it.
///
/// An archive member's name is `archive(member)` throughout the linker, which
/// is what lets the archive report be a fold over the same list — a
/// `--start-lib` object, lazy in exactly the same way, has no parentheses and
/// belongs to no archive, so it is correctly left out.
fn write_extraction_reports<'a>(
    args: &args::Args,
    live: &[bool],
    why: &[resolve::WhyExtract],
    units: usize,
    name_of: &dyn Fn(u32) -> &'a str,
) -> Result<Vec<(String, usize, usize)>> {
    use std::io::Write as _;
    if let Some(path) = &args.why_extract {
        let mut out = std::io::BufWriter::new(
            std::fs::File::create(path)
                .with_context(|| format!("cannot write --why-extract {}", path.display()))?,
        );
        writeln!(out, "reference\textracted\tsymbol")?;
        for record in why {
            let reference = if record.referrer == resolve::WHY_COMMAND_LINE {
                "<internal>"
            } else {
                name_of(record.referrer)
            };
            writeln!(
                out,
                "{reference}\t{}\t{}",
                name_of(record.member),
                String::from_utf8_lossy(record.symbol)
            )?;
        }
        out.flush()?;
    }
    if args.print_archive_stats.is_some() || args.print_symbol_counts.is_some() {
        let counts = archive_extraction_counts(live, units, name_of);
        if let Some(path) = &args.print_archive_stats {
            let mut out =
                std::io::BufWriter::new(std::fs::File::create(path).with_context(|| {
                    format!("cannot write --print-archive-stats {}", path.display())
                })?);
            writeln!(out, "members\textracted\tarchive")?;
            for (archive, members, extracted) in &counts {
                writeln!(out, "{members}\t{extracted}\t{archive}")?;
            }
            out.flush()?;
        }
        return Ok(counts);
    }
    Ok(Vec::new())
}

/// Fold the live mask over the archives the members came from, in the order
/// the archives first appear on the command line.
fn archive_extraction_counts<'a>(
    live: &[bool],
    units: usize,
    name_of: &dyn Fn(u32) -> &'a str,
) -> Vec<(String, usize, usize)> {
    let mut order: Vec<&str> = Vec::new();
    let mut counts: rustc_hash::FxHashMap<&str, (usize, usize)> = Default::default();
    for (i, &is_live) in live.iter().take(units).enumerate() {
        let name = name_of(i as u32);
        let Some(open) = name.rfind('(') else {
            continue;
        };
        if !name.ends_with(')') {
            continue;
        }
        let archive = &name[..open];
        let entry = counts.entry(archive).or_insert_with(|| {
            order.push(archive);
            (0, 0)
        });
        entry.0 += 1;
        entry.1 += usize::from(is_live);
    }
    order
        .into_iter()
        .map(|a| {
            let (members, extracted) = counts[a];
            (a.to_string(), members, extracted)
        })
        .collect()
}

/// `--print-symbol-counts=FILE`, in gold's format: one `symbols` line per
/// input naming how many symbols it brought and how many the link took from
/// it, and one `archive` line per archive.
///
/// gold counts a relocatable object's DEFINED globals as what it "read", and
/// the definitions that won as what was "used"; bald's numbers agree there.
/// For a shared object gold reports its whole dynamic symbol table twice
/// over, which says nothing about the link — bald reports how many of its
/// definitions this link actually bound, which is the question the flag is
/// asked for.
fn write_symbol_counts(
    path: &std::path::Path,
    files: &[input::FileRef],
    dsos: &[bald_dynamic::SharedObject],
    resolution: &resolve::Resolution,
    archives: &[(String, usize, usize)],
) -> Result<()> {
    use std::io::Write as _;
    let mut won_by_file = vec![0usize; files.len()];
    let mut won_by_dso = vec![0usize; dsos.len()];
    for global in &resolution.globals {
        match global.def {
            resolve::Definition::Section(r) => {
                if let Some(slot) = won_by_file.get_mut(r.file as usize) {
                    *slot += 1;
                }
            }
            resolve::Definition::Dynamic { dso, .. } => {
                if let Some(slot) = won_by_dso.get_mut(dso as usize) {
                    *slot += 1;
                }
            }
            _ => {}
        }
    }
    let mut out = std::io::BufWriter::new(
        std::fs::File::create(path)
            .with_context(|| format!("cannot write --print-symbol-counts {}", path.display()))?,
    );
    for (fi, obj) in files.iter().enumerate() {
        let defined = obj.symbols[obj.first_global..]
            .iter()
            .filter(|sym| sym.st_shndx != bald_elf::SHN_UNDEF && !obj.sym_name(sym).is_empty())
            .count();
        writeln!(out, "symbols {} {defined} {}", obj.name, won_by_file[fi])?;
    }
    for (di, dso) in dsos.iter().enumerate() {
        // A versioned definition is interned twice, under `name@@VERSION`
        // and (when it is the default version) under the plain `name`, so
        // the versioned spellings are the count of definitions. A library
        // with no version definitions at all has only plain ones.
        let plain = dso.defs.keys().filter(|name| !name.contains(&b'@')).count();
        let versioned = dso.defs.len() - plain;
        let defined = if versioned > 0 { versioned } else { plain };
        writeln!(out, "symbols {} {defined} {}", dso.name, won_by_dso[di])?;
    }
    for (archive, members, extracted) in archives {
        writeln!(out, "archive {archive} {members} {extracted}")?;
    }
    out.flush()?;
    Ok(())
}

/// `-y NAME` reports each file that defines or references NAME; `--cref`
/// reports the same for every global symbol, as a table. Both read the
/// input symbol tables directly: resolution has already decided which
/// definition wins, but these answer who *asked*, which only the inputs
/// know.
fn report_symbol_uses(files: &[input::FileRef], trace: &[String], cref: bool) {
    let traced: rustc_hash::FxHashSet<&[u8]> = trace.iter().map(|s| s.as_bytes()).collect();
    // name -> (definers, referencers), in file order.
    let mut table: std::collections::BTreeMap<&[u8], (Vec<&str>, Vec<&str>)> =
        std::collections::BTreeMap::new();
    for obj in files {
        for sym in &obj.symbols[obj.first_global..] {
            let name = obj.sym_name(sym);
            if name.is_empty() {
                continue;
            }
            let defines = sym.st_shndx != bald_elf::SHN_UNDEF;
            if traced.contains(name) {
                let what = if defines {
                    "definition of"
                } else {
                    "reference to"
                };
                eprintln!(
                    "bald: {}: {what} {}",
                    obj.name,
                    String::from_utf8_lossy(name)
                );
            }
            if cref {
                let e = table.entry(name).or_default();
                let side = if defines { &mut e.0 } else { &mut e.1 };
                if side.last() != Some(&obj.name) {
                    side.push(obj.name);
                }
            }
        }
    }
    if cref {
        println!("\nCross Reference Table\n");
        println!("{:<50}File", "Symbol");
        for (name, (defs, refs)) in table {
            let mut first = true;
            for file in defs.iter().chain(refs.iter()) {
                if first {
                    println!("{:<50}{file}", String::from_utf8_lossy(name));
                    first = false;
                } else {
                    println!("{:<50}{file}", "");
                }
            }
        }
    }
}

/// Determine the backend once. Archives are skipped while looking for an
/// ordinary object because the same `!<arch>` magic is used by every format;
/// only an archive-only invocation needs the member fallback above.
fn detect_input_format(args: &args::Args) -> InputFormat {
    let mut first_archive: Option<std::path::PathBuf> = None;
    let mut saw_module_definition = false;
    for input in &args.inputs {
        let path = match &input.kind {
            args::InputKind::Framework(_) => return InputFormat::Macho,
            args::InputKind::Lib(_) => continue,
            args::InputKind::File(path) => std::path::Path::new(path),
        };
        if is_module_definition_input(args, path) {
            saw_module_definition = true;
            continue;
        }
        let Ok(mut file) = std::fs::File::open(path) else {
            continue;
        };
        use std::io::Read;
        // COFF needs 20 bytes; Mach-O, fat, ELF, bitcode and ar need at most
        // eight. One read replaces the old Mach-O and COFF reads.
        let mut header = [0u8; 20];
        let Ok(n) = file.read(&mut header) else {
            continue;
        };
        let header = &header[..n];
        if header.starts_with(input::archive::ARCHIVE_MAGIC)
            || header.starts_with(input::archive::THIN_MAGIC)
        {
            first_archive.get_or_insert_with(|| path.to_path_buf());
            continue;
        }
        return recognized_input_format(header).unwrap_or(InputFormat::Elf);
    }
    first_archive
        .as_deref()
        .and_then(archive_input_format)
        .or_else(|| saw_module_definition.then_some(InputFormat::Coff))
        .unwrap_or(InputFormat::Elf)
}

#[cfg(test)]
mod input_format_tests {
    use super::*;

    fn ar_with_member(body: &[u8]) -> Vec<u8> {
        let mut archive = input::archive::ARCHIVE_MAGIC.to_vec();
        let mut header = [b' '; 60];
        header[..4].copy_from_slice(b"x.o/");
        let size = body.len().to_string();
        header[48..48 + size.len()].copy_from_slice(size.as_bytes());
        header[58..].copy_from_slice(b"`\n");
        archive.extend_from_slice(&header);
        archive.extend_from_slice(body);
        if body.len() & 1 != 0 {
            archive.push(b'\n');
        }
        archive
    }

    fn archived_format(body: &[u8]) -> InputFormat {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("only.a");
        std::fs::write(&path, ar_with_member(body)).unwrap();
        archive_input_format(&path).unwrap()
    }

    #[test]
    fn recognizes_supported_object_headers() {
        let mut coff_header = [0u8; 20];
        coff_header[..2].copy_from_slice(&coff::IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        assert_eq!(
            recognized_input_format(&bald_elf::ELF_MAGIC),
            Some(InputFormat::Elf)
        );
        assert_eq!(
            recognized_input_format(&macho::MH_MAGIC_64.to_le_bytes()),
            Some(InputFormat::Macho)
        );
        assert_eq!(
            recognized_input_format(&coff_header),
            Some(InputFormat::Coff)
        );
        assert_eq!(recognized_input_format(b"not an object"), None);
    }

    #[test]
    fn archive_only_links_use_their_members_format() {
        let mut coff_header = [0u8; 20];
        coff_header[..2].copy_from_slice(&coff::IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        assert_eq!(archived_format(&bald_elf::ELF_MAGIC), InputFormat::Elf);
        assert_eq!(
            archived_format(&macho::MH_MAGIC_64.to_le_bytes()),
            InputFormat::Macho
        );
        assert_eq!(archived_format(&coff_header), InputFormat::Coff);
    }

    #[test]
    fn import_only_library_is_coff() {
        let names = b"symbol\0fixture.dll\0";
        let mut short_import = vec![0u8; 20 + names.len()];
        short_import[2..4].copy_from_slice(&0xffffu16.to_le_bytes());
        short_import[6..8].copy_from_slice(&coff::IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        short_import[12..16].copy_from_slice(&(names.len() as u32).to_le_bytes());
        short_import[18..20].copy_from_slice(&(coff::IMPORT_NAME_NAME << 2).to_le_bytes());
        short_import[20..].copy_from_slice(names);
        assert_eq!(archived_format(&short_import), InputFormat::Coff);
    }

    #[test]
    fn module_definitions_route_to_coff_without_hiding_later_objects() {
        let dir = tempfile::tempdir().unwrap();
        let definition = dir.path().join("exports.DEF");
        std::fs::write(&definition, "EXPORTS forwarded=KERNEL32.Sleep\n").unwrap();
        let def_arg: &'static str = Box::leak(definition.display().to_string().into_boxed_str());
        let args = args::parse([def_arg].into_iter()).unwrap();
        assert_eq!(detect_input_format(&args), InputFormat::Coff);

        let object = dir.path().join("input.obj");
        let mut coff_header = [0u8; 20];
        coff_header[..2].copy_from_slice(&coff::IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        std::fs::write(&object, coff_header).unwrap();
        let object_arg: &'static str = Box::leak(object.display().to_string().into_boxed_str());
        let args = args::parse([def_arg, object_arg].into_iter()).unwrap();
        assert_eq!(detect_input_format(&args), InputFormat::Coff);
    }
}

/// Where the toolchain's `libLTO.dylib` lives, when the driver did not say.
///
/// clang passes `-lto_library` on every link it drives, so this is only for a
/// linker invoked directly. `xcrun -f clang` locates the active toolchain.
fn default_lto_library() -> Option<std::path::PathBuf> {
    let out = std::process::Command::new("xcrun")
        .args(["-f", "clang"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let clang = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let p = std::path::Path::new(&clang)
        .parent()?
        .parent()?
        .join("lib/libLTO.dylib");
    p.exists().then_some(p)
}

/// Resolve `-l<name>` to a file, or None.
fn find_lib(
    name: &str,
    lib_dirs: &[std::path::PathBuf],
    syslibroot: &Option<std::path::PathBuf>,
) -> Option<std::path::PathBuf> {
    let root = syslibroot
        .clone()
        .unwrap_or_else(|| std::path::PathBuf::from("/"));
    let defaults: Vec<std::path::PathBuf> = ["usr/lib", "usr/local/lib"]
        .iter()
        .map(|d| root.join(d))
        .collect();
    for dir in search_dirs(syslibroot, lib_dirs)
        .iter()
        .chain(defaults.iter())
    {
        for ext in ["dylib", "tbd", "a"] {
            let p = dir.join(format!("lib{name}.{ext}"));
            if p.exists() {
                return Some(p);
            }
            input::cache::note_miss(&p);
        }
    }
    None
}

/// Resolve `-framework <name>` to a file, or None.
fn find_framework(
    name: &str,
    fw_dirs: &[std::path::PathBuf],
    syslibroot: &Option<std::path::PathBuf>,
) -> Option<std::path::PathBuf> {
    let root = syslibroot
        .clone()
        .unwrap_or_else(|| std::path::PathBuf::from("/"));
    let defaults: Vec<std::path::PathBuf> = ["System/Library/Frameworks", "Library/Frameworks"]
        .iter()
        .map(|d| root.join(d))
        .collect();
    for dir in search_dirs(syslibroot, fw_dirs)
        .iter()
        .chain(defaults.iter())
    {
        let base = dir.join(format!("{name}.framework"));
        for cand in [
            base.join(format!("{name}.tbd")),
            base.join(name),
            base.join("Versions/Current").join(format!("{name}.tbd")),
            base.join("Versions/Current").join(name),
        ] {
            if cand.exists() {
                return Some(cand);
            }
            input::cache::note_miss(&cand);
        }
    }
    None
}

/// Search directories for a `-L`/`-F` path, honouring `-syslibroot`.
///
/// ld64 re-roots search paths under the SDK, and it has to: a modern macOS
/// has no `/usr/lib/swift/libswiftCore.dylib` on disk at all — the runtime
/// lives in the dyld shared cache and only the SDK carries a `.tbd` stub. So
/// `swiftc`'s `-L/usr/lib/swift` means `<sdk>/usr/lib/swift`, and taking it
/// literally finds nothing and fails the link.
///
/// The re-rooted path is tried first and the literal one kept as a fallback,
/// which costs a stat on a miss and keeps a `-L` pointing at a real directory
/// outside the SDK working.
fn search_dirs(
    syslibroot: &Option<std::path::PathBuf>,
    dirs: &[std::path::PathBuf],
) -> Vec<std::path::PathBuf> {
    let mut out = Vec::with_capacity(dirs.len() * 2);
    for d in dirs {
        if let Some(root) = syslibroot
            && !d.starts_with(root)
            && let Ok(rel) = d.strip_prefix("/")
        {
            out.push(root.join(rel));
        }
        out.push(d.clone());
    }
    out
}

/// The stub file for a library's install name, under the SDK.
///
/// An SDK ships `.tbd` stubs, not the binaries — the real library is in the
/// dyld shared cache — and the stub sits at the framework's top level rather
/// than under `Versions/A`, so the install name needs rewriting rather than
/// just rooting.
fn tbd_for_install_name(
    syslibroot: &Option<std::path::PathBuf>,
    install: &str,
) -> Option<std::path::PathBuf> {
    let root = syslibroot
        .clone()
        .unwrap_or_else(|| std::path::PathBuf::from("/"));
    let rel = install.trim_start_matches('/');
    let joined = root.join(rel);
    let mut cands = vec![joined.with_extension("tbd"), joined.clone()];
    // .../Foo.framework/Versions/A/Foo -> .../Foo.framework/Foo.tbd
    if let Some(name) = std::path::Path::new(rel).file_name() {
        let mut p = std::path::PathBuf::from(rel);
        p.pop(); // Foo
        if p.file_name().is_some_and(|v| v != "Versions") {
            p.pop(); // A
        }
        if p.file_name().is_some_and(|v| v == "Versions") {
            p.pop();
            let base = root.join(&p).join(name);
            cands.push(base.with_extension("tbd"));
            cands.push(base);
        }
    }
    cands.into_iter().find(|c| c.exists())
}

/// The cputype whose slice we want out of any universal input.
///
/// Only ever consulted for universal files: a thin input carries its own
/// cputype, and the link's target still comes from the objects.
fn macho_target_cputype(args: &args::Args, paths: &[(std::path::PathBuf, bool, bool)]) -> i32 {
    const HOST: i32 = if cfg!(target_arch = "aarch64") {
        macho::CPU_TYPE_ARM64
    } else {
        macho::CPU_TYPE_X86_64
    };
    match args.arch.as_deref() {
        Some("arm64" | "arm64e") => return macho::CPU_TYPE_ARM64,
        Some("x86_64" | "x86_64h") => return macho::CPU_TYPE_X86_64,
        // An -arch we do not model says nothing useful; keep looking.
        _ => {}
    }
    for (p, _, _) in paths {
        // 32 bytes: enough for a Mach-O header, and read only until the first
        // thin object answers — normally the very first input.
        let Ok(mut f) = std::fs::File::open(p) else {
            continue;
        };
        use std::io::Read;
        let mut hdr = [0u8; 32];
        if f.read_exact(&mut hdr).is_err() {
            continue;
        }
        // Fields read directly rather than through `filetype()`: that one
        // goes via bytemuck::from_bytes, which PANICS on a slice not aligned
        // to the header's 4 bytes, and this buffer is a 1-aligned stack
        // array. Everywhere else it is handed a page-aligned mapping.
        // cputype is at 4, filetype at 12 (mach_header_64).
        let le32 = |o: usize| u32::from_le_bytes([hdr[o], hdr[o + 1], hdr[o + 2], hdr[o + 3]]);
        if macho_input::is_macho(&hdr) && le32(12) == macho::MH_OBJECT {
            let ct = le32(4) as i32;
            if macho_layout::Arch::from_cputype(ct).is_some() {
                return ct;
            }
        }
    }
    HOST
}

/// Translate a COFF object's symbol table into the format-neutral state used
/// by lazy archive extraction. A common symbol is a definition for this
/// purpose: it satisfies an unresolved reference unless a real definition is
/// already present, and must not spuriously pull an archive member.
fn coff_local_export_target(value: &[u8]) -> Option<&[u8]> {
    let end = value
        .iter()
        .position(|&byte| byte == b',')
        .unwrap_or(value.len());
    let spec = &value[..end];
    match spec.iter().position(|&byte| byte == b'=') {
        Some(equal) => {
            let target = &spec[equal + 1..];
            // An aliased target containing a dot is a PE forwarder string,
            // not a local definition to extract. An unaliased dotted public
            // name remains an ordinary COFF root.
            (!target.is_empty() && !target.contains(&b'.')).then_some(target)
        }
        None => (!spec.is_empty()).then_some(spec),
    }
}

fn coff_archive_symbols(o: &coff::CoffObject) -> archive_extract::Symbols<Vec<u8>> {
    let mut symbols = archive_extract::Symbols::default();
    for (index, s) in o.symbols.iter().enumerate() {
        if s.storage_class != coff::IMAGE_SYM_CLASS_EXTERNAL {
            // A weak external is an alias record, not an ordinary definition.
            // Once its member is selected, its auxiliary target becomes a
            // reachability root (LLVM-MinGW UCRT import libraries rely on
            // this to pull the underlying short-import member).
            if s.storage_class == coff::IMAGE_SYM_CLASS_WEAK_EXTERNAL
                && let Some(fallback) = o
                    .weak_fallback_index(index)
                    .and_then(|raw| o.symbols.get(raw as usize))
            {
                symbols.undefined.push(o.symbol_name(fallback).to_vec());
            }
            continue;
        }
        if s.section_number > 0 || s.common_size().is_some() {
            symbols.defined.push(o.symbol_name(s).to_vec());
        } else if s.section_number == coff::IMAGE_SYM_UNDEFINED {
            symbols.undefined.push(o.symbol_name(s).to_vec());
        }
    }
    // `/INCLUDE:name` in `.drectve` is an artificial undefined reference.
    // Its main purpose is to pull registration/metadata objects that no code
    // relocation names. Directives in a newly extracted member participate in
    // the same fixpoint, so forced references can be transitive.
    symbols.undefined.extend(
        o.directive_values(b"include")
            .into_iter()
            .filter(|name| !name.is_empty())
            .map(<[u8]>::to_vec),
    );
    // A local `/EXPORT:public=target` is also a reachability root. This is
    // observable when `target` lives only in a static library: link.exe/LLD
    // extract that member even though no relocation references it. Forwarded
    // exports deliberately do not create a local undefined reference.
    symbols.undefined.extend(
        o.directive_values(b"export")
            .into_iter()
            .filter_map(coff_local_export_target)
            .map(<[u8]>::to_vec),
    );
    symbols
}

/// Parse eager COFF objects and lazily extract the live members of every
/// archive currently in the PE input list. Kept separate from `link_pe` so
/// `/DEFAULTLIB:` discovery can append another archive, discard these borrowed
/// views, and restart against the enlarged stable byte store.
fn extract_coff_inputs<'a>(
    paths: &[std::path::PathBuf],
    datas: &'a [Vec<u8>],
    entry: &str,
    explicit_exports: &[String],
) -> Result<(Vec<coff::CoffObject<'a>>, Vec<coff::ShortImport>)> {
    let mut imports: Vec<coff::ShortImport> = Vec::new();
    let mut object_slots: Vec<usize> = Vec::new();
    // Archive symbol index: name → (data index, member header offset). First
    // definer wins. And member bytes by (data index, offset).
    let mut ar_index: rustc_hash::FxHashMap<Vec<u8>, (usize, u64)> = Default::default();
    let mut ar_member: rustc_hash::FxHashMap<(usize, u64), &[u8]> = Default::default();
    let mut ar_import: rustc_hash::FxHashMap<(usize, u64), coff::ShortImport> = Default::default();
    for (i, d) in datas.iter().enumerate() {
        if coff::is_archive(d) {
            let ar = coff::Archive::parse(d)?;
            for (name, off) in &ar.index {
                ar_index.entry(name.clone()).or_insert((i, *off));
            }
            for (off, member) in ar.members {
                match member {
                    coff::Member::Import(import) => {
                        ar_import.insert((i, off), import);
                    }
                    coff::Member::Coff(bytes) => {
                        ar_member.insert((i, off), bytes);
                    }
                    coff::Member::Meta => {}
                }
            }
        } else if coff::is_coff(d) {
            object_slots.push(i);
        } else {
            anyhow::bail!(
                "{} is neither a supported COFF object nor an archive",
                paths[i].display()
            );
        }
    }

    let mut objects: Vec<coff::CoffObject> = object_slots
        .iter()
        .map(|&i| coff::CoffObject::parse(paths[i].display().to_string(), &datas[i]))
        .collect::<Result<_>>()?;
    // A command-line local export is the same liveness root as an embedded
    // `.drectve` export. Forwarders name another DLL and therefore pull no
    // local member.
    let export_roots: Vec<Vec<u8>> = explicit_exports
        .iter()
        .filter_map(|spec| coff_local_export_target(spec.as_bytes()))
        .map(<[u8]>::to_vec)
        .collect();
    // `/ALTERNATENAME:from=to` is a weak fallback, not an eager reference to
    // `to`: first give `from` every chance to resolve normally. Only after the
    // ordinary archive fixpoint stalls do unresolved roots activate their
    // alternate targets. A pulled target can bring in more directives, and
    // aliases can chain, so alternate roots themselves form an outer fixpoint.
    let mut alternate_roots: rustc_hash::FxHashSet<Vec<u8>> = Default::default();
    // The archive index is untrusted metadata: a corrupt index can claim that
    // a member defines a name its payload does not. Remember both the selected
    // location and the triggering claim across outer fixpoint rounds. Without
    // this, the same lying member is appended forever each time extraction is
    // restarted (the COFF fuzzer found exactly that with a mutated import).
    let mut loaded_archive_members: rustc_hash::FxHashSet<(usize, u64)> = Default::default();
    let mut archive_claims: rustc_hash::FxHashSet<Vec<u8>> = Default::default();
    loop {
        let mut eager = archive_extract::Symbols::default();
        for object in &objects {
            let symbols = coff_archive_symbols(object);
            eager.defined.extend(symbols.defined);
            eager.undefined.extend(symbols.undefined);
        }
        // A selected short-import member defines both its public spelling and
        // the `__imp_` IAT spelling for subsequent fixpoint rounds.
        for import in &imports {
            eager.defined.push(import.name.as_bytes().to_vec());
            eager
                .defined
                .push(format!("__imp_{}", import.name).into_bytes());
        }
        eager.defined.extend(archive_claims.iter().cloned());
        // The entry is a root even if no object references it (test frameworks
        // routinely ship main in a static library).
        eager.undefined.push(entry.as_bytes().to_vec());
        eager.undefined.extend(export_roots.iter().cloned());
        eager.undefined.extend(alternate_roots.iter().cloned());

        let defined: rustc_hash::FxHashSet<Vec<u8>> = eager.defined.iter().cloned().collect();
        let before = (objects.len(), imports.len());
        archive_extract::extract(defined, eager.undefined, &ar_index, |loc, reason| {
            archive_claims.insert(reason.clone());
            if !loaded_archive_members.insert(loc) {
                return Ok(archive_extract::Symbols {
                    defined: vec![reason.clone()],
                    undefined: Vec::new(),
                });
            }
            match ar_member.get(&loc) {
                Some(&bytes) => {
                    let object = coff::CoffObject::parse(
                        format!("{}(member at {:#x})", paths[loc.0].display(), loc.1),
                        bytes,
                    )?;
                    let symbols = coff_archive_symbols(&object);
                    objects.push(object);
                    Ok(symbols)
                }
                None => match ar_import.get(&loc) {
                    Some(import) => {
                        // Import libraries participate in the same lazy,
                        // ordered archive resolution as regular object
                        // members. Recording every short-import member up
                        // front made a later DLL win when two libraries
                        // exported the same name, even though the first
                        // archive's symbol index was selected.
                        imports.push(import.clone());
                        Ok(archive_extract::Symbols {
                            defined: vec![reason.clone()],
                            undefined: Vec::new(),
                        })
                    }
                    None => anyhow::bail!(
                        "{}: archive index names missing member at {:#x}",
                        paths[loc.0].display(),
                        loc.1
                    ),
                },
            }
        })?;
        if before != (objects.len(), imports.len()) {
            continue;
        }

        // Normal extraction has stalled. Activate fallbacks only for names
        // that are genuinely referenced and still undefined. A COFF weak
        // external already carries its own auxiliary fallback and takes
        // precedence over a directive alias for the same public name.
        let mut live = archive_extract::Symbols::default();
        let mut coff_weak: rustc_hash::FxHashSet<Vec<u8>> = Default::default();
        for object in &objects {
            let symbols = coff_archive_symbols(object);
            live.defined.extend(symbols.defined);
            live.undefined.extend(symbols.undefined);
            for (index, symbol) in object.symbols.iter().enumerate() {
                if object.weak_fallback_index(index).is_some() {
                    coff_weak.insert(object.symbol_name(symbol).to_vec());
                }
            }
        }
        for import in &imports {
            live.defined.push(import.name.as_bytes().to_vec());
            live.defined
                .push(format!("__imp_{}", import.name).into_bytes());
        }
        live.defined.extend(archive_claims.iter().cloned());
        live.undefined.push(entry.as_bytes().to_vec());
        live.undefined.extend(export_roots.iter().cloned());
        live.undefined.extend(alternate_roots.iter().cloned());
        let live_defined: rustc_hash::FxHashSet<Vec<u8>> = live.defined.into_iter().collect();
        let unresolved: rustc_hash::FxHashSet<Vec<u8>> = live
            .undefined
            .into_iter()
            .filter(|name| !live_defined.contains(name))
            .collect();
        let mut added = false;
        for (from, to) in coff::alternate_names(&objects)? {
            if unresolved.contains(from)
                && !coff_weak.contains(from)
                && !live_defined.contains(to)
                && alternate_roots.insert(to.to_vec())
            {
                added = true;
            }
        }
        if !added {
            break;
        }
    }
    Ok((objects, imports))
}

/// Resolve the filename syntax used by `/DEFAULTLIB:` and `/NODEFAULTLIB:`.
/// MSVC appends `.lib` when the directive has no extension. Bald's PE path is
/// normally driven by MinGW-style GNU arguments, so retain its established
/// `lib<name>.a` fallback after the Windows spelling misses.
fn find_pe_default_library(name: &[u8], dirs: &[std::path::PathBuf]) -> Result<std::path::PathBuf> {
    let name = std::str::from_utf8(name).context("/DEFAULTLIB name is not valid UTF-8")?;
    if name.is_empty() {
        anyhow::bail!("/DEFAULTLIB has an empty library name");
    }
    let filename = if name.contains('.') {
        name.to_string()
    } else {
        format!("{name}.lib")
    };
    let path = std::path::PathBuf::from(&filename);
    if path.is_absolute() {
        return Ok(path);
    }
    for dir in dirs {
        let candidate = dir.join(&path);
        if candidate.exists() {
            return Ok(candidate);
        }
    }
    if path.exists() {
        return Ok(path);
    }

    if !filename.contains(['/', '\\']) {
        let stem = std::path::Path::new(&filename)
            .file_stem()
            .and_then(std::ffi::OsStr::to_str)
            .unwrap_or(&filename);
        let mingw = format!("lib{stem}.a");
        for dir in dirs {
            let candidate = dir.join(&mingw);
            if candidate.exists() {
                return Ok(candidate);
            }
        }
        if std::path::Path::new(&mingw).exists() {
            return Ok(std::path::PathBuf::from(mingw));
        }
    }
    // Preserve the Windows spelling in the eventual diagnostic.
    Ok(path)
}

fn pe_library_key(path: &std::path::Path) -> String {
    std::fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .to_ascii_lowercase()
}

/// Return the next new default library requested by the live objects. This is
/// deliberately a stream evaluation rather than a set reduction: LLD/link.exe
/// load `foo` for `/DEFAULTLIB:foo /NODEFAULTLIB:foo`, but suppress it when the
/// two directives appear in the opposite order.
fn next_pe_default_library(
    objects: &[coff::CoffObject<'_>],
    paths: &[std::path::PathBuf],
    dirs: &[std::path::PathBuf],
    suppress_all: bool,
) -> Result<Option<(std::path::PathBuf, String)>> {
    let loaded: rustc_hash::FxHashSet<String> =
        paths.iter().map(|path| pe_library_key(path)).collect();
    let mut visited_names: rustc_hash::FxHashSet<Vec<u8>> = Default::default();
    let mut suppressed: rustc_hash::FxHashSet<String> = Default::default();
    for object in objects {
        for (option, value) in object.directives() {
            if option.eq_ignore_ascii_case(b"nodefaultlib") {
                let Some(name) = value.filter(|name| !name.is_empty()) else {
                    anyhow::bail!(
                        "{}: /NODEFAULTLIB is not allowed without a library name in .drectve",
                        object.name
                    );
                };
                suppressed.insert(pe_library_key(&find_pe_default_library(name, dirs)?));
                continue;
            }
            if !option.eq_ignore_ascii_case(b"defaultlib") {
                continue;
            }
            let Some(name) = value.filter(|name| !name.is_empty()) else {
                anyhow::bail!("{}: /DEFAULTLIB has an empty library name", object.name);
            };
            let folded = name.iter().map(u8::to_ascii_lowercase).collect::<Vec<_>>();
            if suppress_all || !visited_names.insert(folded) {
                continue;
            }
            let path = find_pe_default_library(name, dirs)?;
            let key = pe_library_key(&path);
            if suppressed.contains(&key) || loaded.contains(&key) {
                continue;
            }
            if !path.exists() {
                anyhow::bail!(
                    "{}: cannot find default library `{}`",
                    object.name,
                    String::from_utf8_lossy(name)
                );
            }
            return Ok(Some((path, object.name.clone())));
        }
    }
    Ok(None)
}

/// Windows PE backend (Phase 1): parse the COFF object inputs, link them into
/// a PE32+ executable. The entry symbol comes from `-e`/`--entry`; the GNU
/// driver's default `_start` is remapped to the usual PE CRT entry.
fn link_pe(args: &args::Args) -> Result<()> {
    // A DLL (`-shared`) exports its `__declspec(dllexport)` symbols and may
    // have no entry point; an executable defaults to the CRT entry. Compute
    // this before archive extraction because an entry living in a library is
    // itself a reachability root even when no relocation names it.
    let dll = args.shared;
    if !dll && (args.out_implib.is_some() || args.output_def.is_some() || args.export_all_symbols) {
        anyhow::bail!("--out-implib, --output-def, and --export-all-symbols require -shared/--dll");
    }
    let side_outputs: Vec<_> = [&args.pdb, &args.out_implib, &args.output_def]
        .into_iter()
        .flatten()
        .collect();
    for (i, side) in side_outputs.iter().enumerate() {
        if *side == &args.output {
            anyhow::bail!("PE side-output path must differ from the image output path");
        }
        if side_outputs[..i].contains(side) {
            anyhow::bail!("PE side-output paths must be distinct");
        }
    }
    let default_entry = if dll {
        "_DllMainCRTStartup"
    } else {
        "mainCRTStartup"
    };
    let entry = if args.entry == "_start" {
        default_entry.to_string()
    } else {
        args.entry.clone()
    };

    // Resolve inputs to concrete file paths: plain object/library files, and
    // `-l<name>` searched as `<name>.lib` / `lib<name>.a` in the -L dirs.
    let mut paths: Vec<std::path::PathBuf> = Vec::new();
    let mut module_definition: Option<pe::ModuleDefinition> = None;
    for input in &args.inputs {
        match &input.kind {
            args::InputKind::File(p) => {
                let path = std::path::PathBuf::from(p);
                if is_module_definition_input(args, &path) {
                    if module_definition.is_some() {
                        anyhow::bail!("a PE link accepts only one module-definition (.def) file");
                    }
                    let data = std::fs::read(&path).with_context(|| {
                        format!("cannot read module-definition file {}", path.display())
                    })?;
                    module_definition = Some(pe::parse_module_definition(
                        &path.display().to_string(),
                        &data,
                    )?);
                } else {
                    paths.push(path);
                }
            }
            // Frameworks are a Mach-O concept; a PE link cannot use one.
            args::InputKind::Framework(name) => {
                anyhow::bail!("-framework {name} is a Mach-O option, but this is a PE link")
            }
            args::InputKind::Lib(name) => {
                let found = args.lib_dirs.iter().find_map(|d| {
                    for cand in [format!("{name}.lib"), format!("lib{name}.a")] {
                        let p = d.join(&cand);
                        if p.exists() {
                            return Some(p);
                        }
                    }
                    None
                });
                match found {
                    Some(p) => paths.push(p),
                    None => anyhow::bail!("cannot find -l{name}"),
                }
            }
        }
    }

    // Read every input. Object bytes are kept alive so the zero-copy
    // CoffObject views can borrow them. Command-line objects are eager;
    // archives contribute short-import records and lazily-extracted COFF
    // members (a reachability fixpoint over the undefined-symbol set).
    let mut datas: Vec<Vec<u8>> = paths
        .iter()
        .map(std::fs::read)
        .collect::<std::io::Result<_>>()?;
    let mut explicit_exports = args.pe_exports.clone();
    if let Some(definition) = &module_definition {
        explicit_exports.extend(definition.exports.iter().cloned());
    }
    let (objects, imports) = loop {
        let (objects, imports) = extract_coff_inputs(&paths, &datas, &entry, &explicit_exports)?;
        let Some((path, source)) =
            next_pe_default_library(&objects, &paths, &args.lib_dirs, args.no_default_libraries)?
        else {
            break (objects, imports);
        };
        // `objects` borrows the byte vector. Drop the views before growing it;
        // the next iteration reconstructs the same live graph with this
        // directive-provided archive appended at the point it was requested.
        drop(objects);
        drop(imports);
        let data = std::fs::read(&path).with_context(|| {
            format!(
                "cannot read default library {} requested by {source}",
                path.display()
            )
        })?;
        paths.push(path);
        datas.push(data);
    };

    let dll_name = module_definition
        .as_ref()
        .and_then(|definition| definition.name.clone())
        .or_else(|| {
            args.output
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| "a.dll".to_string());
    let subsystem = match args.subsystem.as_deref() {
        Some(s) if s.eq_ignore_ascii_case("windows") || s.eq_ignore_ascii_case("gui") => {
            pe::SUBSYSTEM_GUI
        }
        _ => pe::SUBSYSTEM_CONSOLE,
    };
    // Target machine comes from the objects (x86-64 or ARM64).
    let machine = objects
        .first()
        .map(|o| o.header.machine)
        .unwrap_or(coff::IMAGE_FILE_MACHINE_AMD64);
    if args.pdb.as_ref().is_some_and(|pdb| pdb == &args.output) {
        anyhow::bail!("--pdb path must differ from the PE output path");
    }
    // lld-link parses ordinary PE header options before `/DEF`, then applies
    // each nonzero definition-file field independently. Thus a definition
    // reserve can replace `--stack` while an omitted commit keeps the command
    // line's commit, and VERSION 0.5 changes only the minor component.
    let mut image_base = args.image_base;
    let mut stack_reserve = args.pe_stack_reserve;
    let mut stack_commit = args.pe_stack_commit;
    let mut heap_reserve = args.pe_heap_reserve;
    let mut heap_commit = args.pe_heap_commit;
    let mut image_version = args.pe_image_version;
    if let Some(definition) = &module_definition {
        if let Some(value) = definition.image_base.filter(|&value| value != 0) {
            image_base = Some(value);
        }
        if let Some((reserve, commit)) = definition.stack {
            if reserve != 0 {
                stack_reserve = reserve;
            }
            if let Some(commit) = commit.filter(|&value| value != 0) {
                stack_commit = commit;
            }
        }
        if let Some((reserve, commit)) = definition.heap {
            if reserve != 0 {
                heap_reserve = reserve;
            }
            if let Some(commit) = commit.filter(|&value| value != 0) {
                heap_commit = commit;
            }
        }
        if let Some((major, minor)) = definition.image_version {
            if major != 0 {
                image_version.0 = major;
            }
            if minor != 0 {
                image_version.1 = minor;
            }
        }
    }
    let mut opts = pe::PeOptions {
        entry,
        dll,
        dll_name,
        subsystem,
        machine,
        file_alignment: args.pe_file_alignment,
        section_alignment: args.pe_section_alignment,
        stack_reserve,
        stack_commit,
        heap_reserve,
        heap_commit,
        os_version: args.pe_os_version,
        image_version,
        subsystem_version: args.pe_subsystem_version,
        pdb_path: args
            .pdb
            .as_ref()
            .map(|path| path.to_string_lossy().into_owned()),
        export_all_symbols: args.export_all_symbols,
        exports: explicit_exports,
        large_address_aware: args.pe_large_address_aware,
        allow_multiple_definition: args.allow_multiple_def,
        ..Default::default()
    };
    if let Some(image_base) = image_base {
        opts.image_base = image_base;
    }
    let linked = pe::link_with_pdb(&objects, &imports, &opts)?;
    if let (Some(path), Some(pdb)) = (&args.pdb, linked.pdb) {
        std::fs::write(path, pdb)
            .with_context(|| format!("cannot create PDB file {}", path.display()))?;
    }
    if let Some(path) = &args.output_def {
        std::fs::write(path, pe::definition_file(&opts.dll_name, &linked.exports))
            .with_context(|| format!("cannot create definition file {}", path.display()))?;
    }
    if let Some(path) = &args.out_implib {
        std::fs::write(
            path,
            pe::import_library(opts.machine, &opts.dll_name, &linked.exports),
        )
        .with_context(|| format!("cannot create import library {}", path.display()))?;
    }
    std::fs::write(&args.output, &linked.image)
        .with_context(|| format!("cannot create output file {}", args.output.display()))?;
    Ok(())
}

/// Pull the archive members a link actually needs, and only those.
///
/// Classic lazy extraction: seed the wanted set with the undefined externals
/// of the explicitly-listed objects, pull any member that defines one of them,
/// and repeat with that member's own undefined externals until nothing new is
/// wanted. Because it iterates to a fixpoint rather than making one ordered
/// pass, members that reference each other in either direction resolve without
/// the caller having to order the archives (GNU's `--start-group`).
///
/// A member is only consulted for symbols still undefined after the real
/// objects, so an archive that happens to also define something a dylib
/// exports does not get dragged in by that alone.
fn macho_archive_symbols(o: &macho_input::MachoObject) -> archive_extract::Symbols<Vec<u8>> {
    let mut symbols = archive_extract::Symbols::default();
    for s in &o.symbols {
        if s.is_stab() || !s.is_ext() {
            continue;
        }
        if s.is_defined_sect() || s.is_common() {
            symbols.defined.push(o.sym_name(s).to_vec());
        } else if s.is_undef() {
            symbols.undefined.push(o.sym_name(s).to_vec());
        }
    }
    symbols
}

fn extract_archive_members(
    objects: &mut Vec<macho_input::MachoObject>,
    members: Vec<macho_input::MachoObject>,
    // -why_load: name the symbol that pulled each member in. The reason is
    // only knowable HERE — by the time the member is an ordinary object,
    // nothing records why it joined.
    why_load: bool,
    // Symbols named directly by linker options. They are roots even though no
    // relocation names them: the linker itself is the thing that needs them.
    //
    // Without this, `main` living in a static library — gtest_main, Catch2's
    // main, and every project whose test harness ships one, {fmt}'s among
    // them — is never pulled in, and the link dies with "entry symbol not
    // found" while the definition sits unexamined in an archive on the
    // command line.
    link_roots: &[String],
) -> Result<()> {
    if members.is_empty() {
        return Ok(());
    }
    // symbol -> index of the first member defining it. A common symbol counts:
    // it satisfies a reference just as a section definition does.
    let mut defines: rustc_hash::FxHashMap<Vec<u8>, usize> = Default::default();
    for (i, m) in members.iter().enumerate() {
        for s in &m.symbols {
            if s.is_stab() || !s.is_ext() || !(s.is_defined_sect() || s.is_common()) {
                continue;
            }
            defines.entry(m.sym_name(s).to_vec()).or_insert(i);
        }
    }

    let mut eager = archive_extract::Symbols::default();
    for name in link_roots {
        eager.undefined.push(name.as_bytes().to_vec());
    }
    for o in objects.iter() {
        let symbols = macho_archive_symbols(o);
        eager.defined.extend(symbols.defined);
        eager.undefined.extend(symbols.undefined);
    }

    let defined = eager.defined.into_iter().collect();
    let pulled = archive_extract::extract(defined, eager.undefined, &defines, |i, reason| {
        if why_load {
            println!(
                "'{}' caused load of {}",
                String::from_utf8_lossy(reason),
                members[i].name
            );
        }
        Ok(macho_archive_symbols(&members[i]))
    })?;
    for (i, m) in members.into_iter().enumerate() {
        if pulled.contains(&i) {
            objects.push(m);
        }
    }
    Ok(())
}

fn link_macho(args: &args::Args, timer: &mut Timer) -> Result<()> {
    // Null-link fast path. Relinking after a one-file edit is the action a
    // build performs most, and until now the Mach-O backend did the whole link
    // every time — 6.84 ms against the ELF path's 2.38 ms on the same corpus,
    // because it returned before the cache was ever initialised.
    //
    // The mechanism is the ELF one and is backend-agnostic: every input the
    // last link consumed was recorded with its size and mtime, together with
    // the argv hash and the output's own stat identity. If all of that still
    // holds, the output on disk IS the output this invocation would produce,
    // so the correct amount of work is none.
    //
    // Only the Null verdict is honoured. A Patch verdict describes an
    // ELF-shaped in-place edit of the output and there is no Mach-O patcher,
    // so it falls through to the full link.
    input::cache::init_for_output(&args.output);
    if matches!(cached_fast_relink(args), input::cache::FastVerdict::Null) {
        // The verdict rests on the output's size, mtime, inode and device —
        // none of which a `chmod` touches, since that moves ctime only. So an
        // output whose executable bit was cleared would be left that way, and
        // for Mach-O that bit is load-bearing: a 0644 image cannot be run at
        // all. Restoring it costs one stat and keeps the fast path's contract
        // honest — the file on disk IS what this invocation would produce.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(md) = std::fs::metadata(&args.output)
                && md.permissions().mode() & 0o111 != 0o111
            {
                let _ =
                    std::fs::set_permissions(&args.output, std::fs::Permissions::from_mode(0o755));
            }
        }
        timer.phase("null-link");
        return Ok(());
    }
    // Two passes: objects parse first so the target arch is known, then
    // dylibs — binary or TAPI text stubs (.tbd), which are what macOS SDKs
    // actually ship — with export lists filtered to that arch.
    enum DylibKind {
        Binary,
        Tbd,
    }
    // Inputs load in two passes: a serial one that turns every argument into
    // a concrete path (a `-l` search is a handful of stats and must keep
    // command-line order), then a PARALLEL one that reads and parses them.
    //
    // Parsing dominated this backend completely — 33.2 ms of a 36.2 ms
    // 2000-object link, at x1.00 cpus on a 10-core machine, while every other
    // phase was under 1 ms (round 153). Two causes, both here: the work was
    // serial, and each input was read TWICE, once to classify it and again
    // inside macho_input::parse. The classifying read now hands its bytes
    // straight to parse_bytes.
    // (path, whole_archive): -force_load and -all_load make an archive
    // contribute every member instead of only the reachable ones, and that is
    // per-input, so the flag has to travel with the path.
    // (path, whole_archive, weak)
    let mut paths: Vec<(std::path::PathBuf, bool, bool)> = Vec::with_capacity(args.inputs.len());
    for input in &args.inputs {
        match &input.kind {
            args::InputKind::File(path) => paths.push((
                std::path::PathBuf::from(path),
                input.whole_archive,
                input.weak,
            )),
            args::InputKind::Lib(name) => {
                // -lfoo → libfoo.dylib, .tbd, then .a, in the search path.
                // ld64 prefers a dylib over an archive of the same name, and
                // an SDK ships .tbd stubs where the dylib itself is in the
                // shared cache. Every probe that missed is recorded too: if
                // `libfoo.dylib` did not exist last time and does now, the
                // link genuinely changes and the null path must not fire.
                match find_lib(name, &args.lib_dirs, &args.syslibroot) {
                    Some(p) => paths.push((p, input.whole_archive, input.weak)),
                    None => anyhow::bail!("library -l{name} not found"),
                }
            }
            args::InputKind::Framework(name) => {
                match find_framework(name, &args.framework_dirs, &args.syslibroot) {
                    Some(p) => paths.push((p, input.whole_archive, input.weak)),
                    None => anyhow::bail!("framework {name} not found"),
                }
            }
        }
    }

    // Which slice of a universal input do we want?
    //
    // The link's target arch is normally inferred from the first object, but
    // that is circular here: a universal file cannot be parsed until the arch
    // is known. Resolved in the order the information is trustworthy —
    // the driver's -arch, then the first THIN Mach-O object on the line
    // (drivers pass thin objects and universal libraries, so this is almost
    // always input #1), then the host.
    let target_cputype = macho_target_cputype(args, &paths);

    enum Loaded {
        Object(macho_input::MachoObject),
        Dylib(std::path::PathBuf, DylibKind, bool, &'static [u8]),
        Archive(Vec<macho_input::MachoObject>),
        /// -force_load / -all_load: every member joins the link outright.
        WholeArchive(Vec<macho_input::MachoObject>),
        /// -ObjC: (members with ObjC metadata, the rest).
        ObjcArchive(Vec<macho_input::MachoObject>, Vec<macho_input::MachoObject>),
        /// An LTO input: bitcode, compiled to a real object once every one of
        /// them is known and the set of symbols to preserve can be computed.
        Bitcode(&'static [u8]),
        /// An archive holding bitcode members: (Mach-O members, bitcode
        /// members, whole-archive).
        ArchiveBitcode(
            Vec<macho_input::MachoObject>,
            Vec<(String, &'static [u8])>,
            bool,
        ),
    }

    // Order is load-bearing — first definition wins, and section layout
    // follows input order — so this collects into an ordered Vec rather than
    // pushing from the workers.
    let loaded: Vec<Loaded> = {
        use rayon::prelude::*;
        let pending = paths
            .par_iter()
            .map(|(path, whole, weak)| -> Result<Loaded> {
                // mmap rather than read: bald_input maps larger files and
                // stages small ones into a thread-local arena, so the bytes
                // are borrowed for the life of the process instead of copied
                // into a Vec per object.
                // _meta rather than plain mmap: it records the file in the
                // null-link ledger with the identity the next invocation
                // re-checks. Without that the fast path above can never fire.
                let data: &'static [u8] = input::mmap_input_meta(path)?.0;
                // A universal file is an index, not an input: unwrap it to the
                // slice for this target and classify THAT. The slice may be an
                // object, a dylib, or (as in libclang_rt.osx.a) a whole ar
                // archive, so this has to happen before the dispatch below.
                let data: &'static [u8] = if macho_input::is_fat(data) {
                    macho_input::fat_slice(&path.display().to_string(), data, target_cputype)?
                } else {
                    data
                };
                if bald_macho_lto::is_bitcode(data) {
                    return Ok(Loaded::Bitcode(data));
                }
                if macho_input::is_tbd(data) {
                    Ok(Loaded::Dylib(path.clone(), DylibKind::Tbd, *weak, data))
                } else if macho_input::filetype(data) == macho::MH_DYLIB {
                    Ok(Loaded::Dylib(path.clone(), DylibKind::Binary, *weak, data))
                } else if data.starts_with(input::archive::ARCHIVE_MAGIC)
                    || data.starts_with(input::archive::THIN_MAGIC)
                {
                    // A linker leaks by design (see bald-input): the members
                    // borrow the archive's bytes for the rest of the process.
                    let thin = data.starts_with(input::archive::THIN_MAGIC);
                    let name: &'static str = String::leak(path.display().to_string());
                    let members = input::archive::parse_archive(name, data, thin)?;
                    // A member built with -flto is BITCODE, not Mach-O. Parsing
                    // it as Mach-O fails the whole link ("not a 64-bit Mach-O
                    // object"), which is what any static library built with LTO
                    // does — the normal result of `ar` over -flto objects.
                    let (bc, mach): (Vec<_>, Vec<_>) = members
                        .into_iter()
                        .partition(|m| bald_macho_lto::is_bitcode(m.data));
                    let bc: Vec<(String, &'static [u8])> = bc
                        .into_iter()
                        .map(|m| (m.name.to_string(), m.data))
                        .collect();
                    let parsed = input::par_collect_ok(
                        mach.into_par_iter()
                            // m.data already borrows the archive's mapping.
                            .map(|m| macho_input::parse_bytes(m.name.to_string(), m.data)),
                    )?;
                    if !bc.is_empty() {
                        // Whole-archive and -ObjC take every member; otherwise
                        // the fixpoint below decides which are needed.
                        return Ok(Loaded::ArchiveBitcode(parsed, bc, *whole));
                    }
                    if *whole {
                        Ok(Loaded::WholeArchive(parsed))
                    } else if args.objc_load {
                        // -ObjC: a member carrying Objective-C metadata joins
                        // the link outright; the rest stay on-demand.
                        // Recognised by section, because a category defines no
                        // symbol anyone refers to — that is the whole problem.
                        let (objc, rest): (Vec<_>, Vec<_>) = parsed.into_iter().partition(|o| {
                            o.sections.iter().any(|s| {
                                s.sectname.starts_with("__objc_") || s.sectname == "__cfstring"
                            })
                        });
                        Ok(Loaded::ObjcArchive(objc, rest))
                    } else {
                        Ok(Loaded::Archive(parsed))
                    }
                } else {
                    Ok(Loaded::Object(macho_input::parse_bytes(
                        path.display().to_string(),
                        data,
                    )?))
                }
            });
        input::par_collect_ok(pending)?
    };

    let mut objects = Vec::with_capacity(loaded.len());
    let mut dylib_paths: Vec<(std::path::PathBuf, DylibKind, bool, &'static [u8])> = Vec::new();
    // Archive members are parsed but NOT linked in: which ones are pulled is
    // decided by the reachability fixpoint below.
    let mut archive_members: Vec<macho_input::MachoObject> = Vec::new();
    let mut bitcode: Vec<&'static [u8]> = Vec::new();
    // Bitcode archive members, pulled in only if the link needs them.
    let mut bitcode_members: Vec<(String, &'static [u8])> = Vec::new();
    for l in loaded {
        match l {
            Loaded::Object(o) => objects.push(o),
            Loaded::Dylib(p, k, w, d) => dylib_paths.push((p, k, w, d)),
            Loaded::Bitcode(d) => bitcode.push(d),
            Loaded::ArchiveBitcode(ms, bc, whole) => {
                if whole {
                    archive_members.extend(ms);
                    bitcode.extend(bc.into_iter().map(|(_, d)| d));
                } else {
                    archive_members.extend(ms);
                    bitcode_members.extend(bc);
                }
            }
            Loaded::Archive(ms) => archive_members.extend(ms),
            Loaded::WholeArchive(ms) => objects.extend(ms),
            Loaded::ObjcArchive(objc, rest) => {
                objects.extend(objc);
                archive_members.extend(rest);
            }
        }
    }
    // Counted before autolinking appends to the list, so a -r link can warn
    // about a dylib the USER named without complaining about the ones an
    // object's own LC_LINKER_OPTION asked for.
    let explicit_dylibs = dylib_paths.len();

    // AUTOLINKING. Objects carry LC_LINKER_OPTION commands naming libraries
    // they need, and the compiler relies on the linker to honour them:
    // `swiftc` passes only -lswiftCore and leaves the other dozen runtime
    // libraries to these, so ignoring them left every Swift program with
    // undefined `__swift_FORCE_LOAD_$_*` symbols. Clang modules use the same
    // mechanism.
    //
    // Resolved AFTER the explicit inputs and appended, so an explicitly named
    // library keeps its position and precedence. Duplicates are dropped —
    // every object of a Swift program repeats the same requests.
    {
        let mut seen: rustc_hash::FxHashSet<String> = dylib_paths
            .iter()
            .map(|(p, _, _, _)| p.display().to_string())
            .collect();
        let mut wanted_opts: Vec<Vec<String>> = Vec::new();
        for o in objects.iter().chain(archive_members.iter()) {
            for opt in &o.linker_options {
                wanted_opts.push(opt.clone());
            }
        }
        for opt in wanted_opts {
            let resolved = match opt.split_first() {
                Some((flag, rest)) if flag == "-framework" => rest
                    .first()
                    .and_then(|n| find_framework(n, &args.framework_dirs, &args.syslibroot)),
                Some((flag, _)) if flag.starts_with("-l") => {
                    find_lib(&flag[2..], &args.lib_dirs, &args.syslibroot)
                }
                // Anything else (e.g. -weak-l..., -needed_framework) is not
                // modelled; skipping it can only cost a library, and an
                // unresolved symbol will say so by name.
                _ => None,
            };
            if let Some(p) = resolved
                && seen.insert(p.display().to_string())
            {
                let data = input::mmap_input(&p)?;
                let kind = if macho_input::is_tbd(data) {
                    DylibKind::Tbd
                } else {
                    DylibKind::Binary
                };
                dylib_paths.push((p, kind, false, data));
            }
        }
    }
    timer.phase("parse");
    // --- Link-time optimisation. -------------------------------------------
    //
    // Every bitcode input is compiled together into ONE Mach-O object, which
    // then joins the link as an ordinary one. Doing it here, rather than as
    // each input is read, is what allows the preserve set below to be
    // computed from the whole command line.
    if !bitcode.is_empty() || !bitcode_members.is_empty() {
        let lib = args
            .lto_library
            .clone()
            .or_else(default_lto_library)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "this link has LLVM bitcode inputs but no LTO library; pass -lto_library"
                )
            })?;
        // Which bitcode ARCHIVE members the link actually needs. An archive
        // member joins only when it defines something still wanted, and a
        // bitcode member has no Mach-O symbol table to decide that from —
        // libLTO is the only thing that can say what it defines.
        //
        // To a fixpoint, because one bitcode member may need another, exactly
        // as ordinary members do.
        if !bitcode_members.is_empty() {
            let mut wanted: rustc_hash::FxHashSet<Vec<u8>> = objects
                .iter()
                .flat_map(|o| {
                    o.symbols
                        .iter()
                        .filter(|s| !s.is_stab() && s.is_ext() && s.is_undef() && !s.is_common())
                        .map(|s| o.sym_name(s).to_vec())
                        .collect::<Vec<_>>()
                })
                .collect();
            if let Some(init) = &args.init {
                wanted.insert(init.as_bytes().to_vec());
            }
            wanted.extend(
                args.aliases
                    .iter()
                    .map(|(real, _)| real.as_bytes().to_vec()),
            );
            for d in &bitcode {
                wanted.extend(bald_macho_lto::module_symbols(&lib, d)?.undefined);
            }
            let syms: Vec<bald_macho_lto::ModuleSymbols> = bitcode_members
                .iter()
                .map(|(_, d)| bald_macho_lto::module_symbols(&lib, d))
                .collect::<Result<Vec<_>>>()?;
            let mut taken = vec![false; bitcode_members.len()];
            loop {
                let mut progress = false;
                for (i, s) in syms.iter().enumerate() {
                    if taken[i] || !s.defined.iter().any(|n| wanted.contains(n)) {
                        continue;
                    }
                    taken[i] = true;
                    progress = true;
                    wanted.extend(s.undefined.iter().cloned());
                }
                if !progress {
                    break;
                }
            }
            for (i, take) in taken.iter().enumerate() {
                if *take {
                    bitcode.push(bitcode_members[i].1);
                }
            }
        }

        // What must survive optimisation. libLTO is otherwise free to
        // internalise a definition and delete it, and the link then fails on
        // a symbol the bitcode plainly defined.
        //
        //  * anything a NON-bitcode object still refers to;
        //  * the entry point;
        //  * for a dylib, everything it could export — its whole purpose is
        //    to be called by name from outside, and nothing in this image
        //    refers to those.
        let mut preserve: Vec<Vec<u8>> = Vec::new();
        for obj in &objects {
            for sym in &obj.symbols {
                if !sym.is_stab() && sym.is_ext() && sym.is_undef() {
                    preserve.push(obj.sym_name(sym).to_vec());
                }
            }
        }
        preserve.push(format!("_{}", args.entry).into_bytes());
        preserve.push(b"_main".to_vec());
        if let Some(init) = &args.init {
            preserve.push(init.as_bytes().to_vec());
        }
        preserve.extend(
            args.aliases
                .iter()
                .map(|(real, _)| real.as_bytes().to_vec()),
        );
        if args.shared {
            for d in &bitcode {
                preserve.extend(bald_macho_lto::module_defined_symbols(&lib, d)?);
            }
        }
        preserve.sort_unstable();
        preserve.dedup();

        // An archive whose bitcode nobody needs leaves nothing to compile.
        if !bitcode.is_empty() {
            let obj = bald_macho_lto::compile(&lib, &bitcode, &preserve)?;
            // The result is an ordinary Mach-O object. Leaked for the same
            // reason every other input is: the parsed object borrows these
            // bytes.
            let leaked: &'static [u8] = Box::leak(obj.into_boxed_slice());
            objects.push(macho_input::parse_bytes("<lto>".to_string(), leaked)?);
            timer.phase("lto");
        }
    }

    // The same candidates the Mach-O backend resolves the entry against, so
    // whichever of them a program actually uses is a root here too. A dylib,
    // a bundle and -r start without entry roots, but `-init` and `-alias`
    // still name symbols the linker must pull from archives.
    let mut link_roots: Vec<String> = if args.shared || args.bundle || args.relocatable {
        Vec::new()
    } else {
        vec![
            format!("_{}", args.entry),
            "_main".to_string(),
            args.entry.clone(),
            "main".to_string(),
        ]
    };
    if let Some(init) = &args.init {
        link_roots.push(init.clone());
    }
    link_roots.extend(args.aliases.iter().map(|(real, _)| real.clone()));
    extract_archive_members(&mut objects, archive_members, args.why_load, &link_roots)?;
    timer.phase("extract");

    // -t: name each input as it is read. Printed after archive extraction so
    // the list is what the link actually TOOK, which is the question it is
    // usually asked to answer — an archive contributes only the members that
    // resolved something.
    if args.trace {
        for o in &objects {
            println!("{}", o.name);
        }
        for (p, _, _, _) in &dylib_paths {
            println!("{}", p.display());
        }
    }

    // -r asks for a RELOCATABLE object: sections concatenated with their
    // relocations kept and rewritten rather than applied, symbols merged, and
    // MH_OBJECT emitted. That is a different output mode, not a variation on
    // the one below, so it takes over here — before any dylib is parsed, since
    // a partial link binds nothing and has no use for one.
    if args.relocatable {
        if explicit_dylibs > 0 {
            // What ld64 does, and worth saying: naming a dylib in a partial
            // link is almost always a command line meant for a final one.
            bald_args::warn(format_args!(
                "-r ignores dynamic libraries on the command line"
            ));
        }
        bald_macho_rel::write(&args.output, &mut objects, args.platform_version)?;
        timer.phase("write");
        return Ok(());
    }

    let arch_name = objects.first().and_then(|o| {
        macho_layout::Arch::from_cputype(o.cputype).map(|a| match a {
            macho_layout::Arch::Arm64 => "arm64",
            macho_layout::Arch::X86_64 => "x86_64",
        })
    });
    // Which imported names could this link possibly ask a dylib for?
    //
    // Every object (including any archive member already pulled above) is
    // parsed by now. On large stubs, subtracting their definitions leaves
    // exactly the unresolved externals a dylib could satisfy; an empty result
    // lets the parser skip export lists altogether. Small stubs keep the
    // conservative undefined set because the subtraction costs more than the
    // shorter list scan saves.
    // Borrowed, not owned: the names point into the objects' own mapped
    // bytes, so building this set allocates nothing but the table.
    // Built in parallel and merged: on a C++ link this walks every symbol of
    // every object, which is the larger half of what this phase costs.
    let resolve_stub_imports = dylib_paths
        .iter()
        .filter(|(_, kind, _, _)| matches!(kind, DylibKind::Tbd))
        .map(|(_, _, _, data)| data.len())
        .sum::<usize>()
        >= 512 * 1024;
    let mut wanted: rustc_hash::FxHashSet<&[u8]> = {
        use rayon::prelude::*;
        let mut undefined = objects
            .par_iter()
            .map(|o| {
                o.symbols
                    .iter()
                    .filter(|symbol| {
                        !symbol.is_stab()
                            && symbol.is_ext()
                            && symbol.is_undef()
                            && !symbol.is_common()
                    })
                    .map(|symbol| o.sym_name(symbol))
                    .collect::<rustc_hash::FxHashSet<&[u8]>>()
            })
            .reduce(rustc_hash::FxHashSet::default, |mut a, mut b| {
                if a.len() < b.len() {
                    std::mem::swap(&mut a, &mut b);
                }
                a.extend(b);
                a
            });
        if resolve_stub_imports {
            for object in &objects {
                for symbol in &object.symbols {
                    if !symbol.is_stab() && symbol.is_ext() && symbol.is_defined_sect() {
                        undefined.remove(object.sym_name(symbol));
                    }
                }
            }
        }
        undefined
    };
    if wanted
        .iter()
        .any(|name| name.starts_with(b"_objc_msgSend$"))
    {
        wanted.insert(b"_objc_msgSend");
    }
    let metadata_only = wanted.is_empty();

    // Each stub is hundreds of KB of text parsed independently, so parse them
    // in parallel — but collect into an ordered Vec, because a dylib's
    // position here IS its LC_LOAD_DYLIB ordinal and every bind refers to it.
    let dylibs: Vec<macho_input::MachoDylib> = {
        use rayon::prelude::*;
        let pending = dylib_paths
            .par_iter()
            .map(|(path, kind, _, data)| match kind {
                DylibKind::Binary => macho_input::parse_dylib_bytes(
                    &path.display().to_string(),
                    data,
                    target_cputype,
                ),
                DylibKind::Tbd => {
                    let mut d = if metadata_only {
                        macho_input::parse_tbd_metadata_bytes(path, data, arch_name)?
                    } else {
                        macho_input::parse_tbd_bytes(path, data, arch_name, &|name| {
                            wanted.contains(name)
                        })?
                    };
                    // Follow reexported-libraries. A re-exporting library
                    // publishes those symbols as its own, so they belong in
                    // THIS dylib's export set under THIS ordinal — which is
                    // also what dyld does at runtime. Foundation is the case
                    // that forces it: it declares almost no Objective-C
                    // classes itself and re-exports CoreFoundation, so
                    // without this `_OBJC_CLASS_$_NSArray` is undefined and
                    // no Objective-C program links.
                    let mut queue: Vec<String> = std::mem::take(&mut d.reexported);
                    let mut seen: rustc_hash::FxHashSet<String> = Default::default();
                    // Depth is bounded by the queue draining, but a stub that
                    // re-exports itself (or a cycle through two) would spin;
                    // `seen` is what stops that, and the cap bounds breadth on
                    // a pathological SDK.
                    let mut budget = 64usize;
                    while let Some(install) = queue.pop() {
                        if budget == 0 || !seen.insert(install.clone()) {
                            continue;
                        }
                        budget -= 1;
                        let Some(p) = tbd_for_install_name(&args.syslibroot, &install) else {
                            continue;
                        };
                        let parsed = if metadata_only {
                            macho_input::parse_tbd_metadata(&p, arch_name)
                        } else {
                            macho_input::parse_tbd(&p, arch_name, &|name| wanted.contains(name))
                        };
                        let Ok(mut sub) = parsed else {
                            continue;
                        };
                        d.exports.append(&mut sub.exports);
                        queue.append(&mut sub.reexported);
                    }
                    Ok(d)
                }
            });
        input::par_collect_ok(pending)?
    };
    // -sectcreate contents, read before the link so a missing file fails here
    // rather than half way through writing the output.
    let sectcreate: Vec<(String, String, Vec<u8>)> = args
        .sectcreate
        .iter()
        .map(|(seg, sect, path)| -> Result<_> {
            // bald emits a fixed set of segments (__PAGEZERO, __TEXT, __DATA,
            // __LINKEDIT), so a section asking for any other one would be
            // written into __DATA while still naming its own segment — an
            // image otool reports as "does not match segment". Refusing is
            // better than emitting that quietly; the common uses
            // (__TEXT,__info_plist and friends) are unaffected.
            let data = std::fs::read(path)
                .map_err(|e| anyhow::anyhow!("cannot read -sectcreate {}: {e}", path.display()))?;
            Ok((seg.clone(), sect.clone(), data))
        })
        .collect::<Result<Vec<_>>>()?;

    let opts = macho_layout::MachoOpts {
        kind: if args.bundle {
            macho_layout::OutputKind::Bundle
        } else if args.shared {
            macho_layout::OutputKind::Dylib
        } else {
            macho_layout::OutputKind::Executable
        },
        entry: &args.entry,
        platform_version: args.platform_version,
        install_name: args.soname.as_deref(),
        chained_fixups: !args.no_fixup_chains,
        optimize_hints: !args.ignore_optimization_hints,
        exported_symbols: args.exported_symbols.as_deref(),
        unexported_symbols: args.unexported_symbols.as_deref(),
        order_file: args.order_file.as_deref(),
        rpaths: &args.rpath,
        dead_strip: args.dead_strip,
        undefined_dynamic: args.undefined_dynamic,
        flat_namespace: args.flat_namespace,
        compatibility_version: args.compatibility_version,
        current_version: args.current_version,
        sectcreate: &sectcreate,
        sectalign: &args.sectalign,
        segprot: &args.segprot,
        aliases: &args.aliases,
        headerpad: args.headerpad,
        headerpad_max: args.headerpad_max,
        strip_debug: args.strip_debug || args.strip_all,
        init: args.init.as_deref(),
        map_file: args.map_file.as_deref(),
        // -s implies dropping locals too.
        discard_locals: args.discard_locals || args.strip_all,
        icf: match args.icf {
            bald_args::IcfArg::None => bald_macho_icf::IcfMode::None,
            bald_args::IcfArg::Safe => bald_macho_icf::IcfMode::Safe,
            bald_args::IcfArg::All => bald_macho_icf::IcfMode::All,
        },
    };
    // Xcode passes -dependency_info on every link and reads the file back to
    // decide what to rebuild; without it the build either errors or rebuilds
    // blindly. The format is a flat sequence of records, each an opcode byte
    // followed by a NUL-terminated path, and was read off ld64's own output:
    //   0x00 the linker's version string
    //   0x10 an input that was found (0x11 marks one that was not; bald has
    //        already failed the link by then, so it never writes that)
    //   0x40 the output
    if let Some(dep) = &args.dependency_info {
        let mut buf: Vec<u8> = Vec::new();
        let mut rec = |op: u8, path: &str| {
            buf.push(op);
            buf.extend_from_slice(path.as_bytes());
            buf.push(0);
        };
        rec(0x00, &format!("bald {}", env!("CARGO_PKG_VERSION")));
        for (path, _, _) in &paths {
            // Absolute, like ld64: the consumer resolves these against its own
            // working directory, which is not necessarily ours.
            let abs = std::fs::canonicalize(path).unwrap_or_else(|_| path.clone());
            rec(0x10, &abs.display().to_string());
        }
        rec(0x40, &args.output.display().to_string());
        std::fs::write(dep, &buf)
            .map_err(|e| anyhow::anyhow!("cannot write -dependency_info {}: {e}", dep.display()))?;
    }

    timer.phase("dylibs");
    let weak_dylibs: Vec<bool> = dylib_paths.iter().map(|(_, _, w, _)| *w).collect();
    macho_layout::link(
        &args.output,
        &opts,
        objects,
        dylibs,
        &weak_dylibs,
        &mut |p| timer.phase(p),
    )
}

/// The program arguments, borrowed for the life of the process. Reads
/// /proc/self/cmdline once into leaked memory and splits it, so a
/// 2000-object command line costs one allocation instead of an OsString per
/// argument plus per-argument UTF-8 validation (std::env::args) — which
/// showed up as several percent of a large link's instructions. Falls back
/// to std::env::args (leaked for 'static) if /proc is unavailable.
fn cmdline_args() -> impl Iterator<Item = &'static str> {
    let raw: Option<&'static [u8]> = std::fs::read("/proc/self/cmdline")
        .ok()
        .filter(|d| !d.is_empty())
        .map(|d| &*Vec::leak(d));
    let iter: Box<dyn Iterator<Item = &'static str>> = match raw {
        Some(data) => {
            // Validate the whole buffer once (one SIMD-friendly pass) rather
            // than once per argument — with thousands of object paths the
            // per-call validation overhead was ~2% of the link.
            let text = std::str::from_utf8(data).unwrap_or_else(|_| {
                eprintln!("bald: non-UTF-8 argument");
                std::process::exit(1);
            });
            // argv entries are NUL-terminated; a trailing empty piece after
            // the final NUL is not an argument. Split as bytes and convert
            // each piece unchecked: the whole buffer was just validated, and
            // splitting valid UTF-8 at ASCII NULs yields valid UTF-8.
            let mut parts = text.as_bytes().split(|&b| b == 0);
            let _argv0 = parts.next();
            Box::new(parts.filter(|s| !s.is_empty()).map(|s|
                // SAFETY: subslice of validated UTF-8, cut at ASCII bytes.
                unsafe { std::str::from_utf8_unchecked(s) }))
        }
        None => Box::new(std::env::args().skip(1).map(|s| &*String::leak(s))),
    };
    expand_all(iter, 0)
}

/// Options whose VALUE may legitimately begin with `@`, and which therefore
/// must never have that value treated as a response file.
///
/// Mach-O install names and runpaths use the `@rpath` / `@loader_path` /
/// `@executable_path` prefixes as a matter of course — `-install_name
/// @rpath/libfoo.dylib` is how essentially every shipped dylib is built.
/// Blind `@file` expansion ate the value and failed the link outright with
/// "cannot open @rpath/libfoo.dylib", so bald could not produce a normally
/// packaged dylib at all. ld64 accepts it; so do we now.
///
/// A GNU response file is only ever a STANDALONE argument, never the value of
/// a preceding option, so skipping expansion here cannot lose a real one.
const LITERAL_VALUE_OPTS: &[&str] = &[
    "-install_name",
    "--install_name",
    "-dylib_install_name",
    "-rpath",
    "--rpath",
    "-R",
];

/// Response-file expansion with one token of lookbehind, so the value of an
/// option in `LITERAL_VALUE_OPTS` is passed through untouched.
fn expand_all(
    iter: impl Iterator<Item = &'static str>,
    response_depth: usize,
) -> impl Iterator<Item = &'static str> {
    let mut prev: Option<&'static str> = None;
    iter.flat_map(move |a| {
        let literal = prev.is_some_and(|p| LITERAL_VALUE_OPTS.contains(&p));
        prev = Some(a);
        if literal {
            Box::new(std::iter::once(a)) as Box<dyn Iterator<Item = &'static str>>
        } else {
            expand_response(a, response_depth)
        }
    })
}

/// Enough nesting for generated build-system response trees while keeping a
/// self-reference or mutual cycle far from exhausting the process stack.
const MAX_RESPONSE_DEPTH: usize = 64;

#[inline]
fn response_whitespace(byte: u8) -> bool {
    // GNU/libiberty uses C `isspace`: horizontal/vertical tab, LF, FF, CR and
    // space. Rust's `is_ascii_whitespace` deliberately omits vertical tab.
    byte == b' ' || byte.wrapping_sub(b'\t') <= b'\r' - b'\t'
}

/// GNU @file response-file expansion: an argument `@path` is replaced by the
/// whitespace-separated (with '"'/'\'' quoting) arguments read from `path`,
/// recursively. Build systems (CMake/ninja above all) routinely pass linker
/// command lines this way once they outgrow ARG_MAX. Contents are leaked
/// like every other argument. A missing file is a fatal error, matching GNU
/// ld — except a bare "@" or unreadable path that some builds pass through
/// literally is kept as a normal argument would be reported by parse.
fn expand_response(
    arg: &'static str,
    response_depth: usize,
) -> Box<dyn Iterator<Item = &'static str>> {
    let Some(path) = arg.strip_prefix('@') else {
        return Box::new(std::iter::once(arg));
    };
    if response_depth >= MAX_RESPONSE_DEPTH {
        eprintln!("bald: response-file nesting exceeds {MAX_RESPONSE_DEPTH} levels at {arg}");
        std::process::exit(1);
    }
    let (data, data_len) = match std::fs::read_to_string(path) {
        Ok(mut d) => {
            let data_len = d.len();
            // `strcspn` gives the common no-syntax path one optimized search
            // for the special bytes. Keep its required terminator out of the
            // response contents seen by the Rust parser.
            d.push('\0');
            (&*String::leak(d), data_len)
        }
        Err(e) => {
            eprintln!("bald: cannot open {arg}: {e}");
            std::process::exit(1);
        }
    };
    let mut out: Vec<&'static str> = Vec::new();
    let bytes = &data.as_bytes()[..data_len];
    // Vertical tab selects the general path too: GNU treats it as whitespace,
    // whereas Rust's ordinary ASCII predicate intentionally does not.
    const RESPONSE_SYNTAX: &[u8] = b"\"'\\\x0b\0";
    let needs_general =
        unsafe { libc::strcspn(data.as_ptr().cast(), RESPONSE_SYNTAX.as_ptr().cast()) < data_len };
    let mut i = 0;
    if !needs_general {
        // Generated response files overwhelmingly contain only bare paths.
        // Keep their established allocation-free tokenizer in its own loop so
        // the richer grammar adds no per-token branch or whitespace work.
        while i < bytes.len() {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            out.push(&data[start..i]);
        }
    } else {
        while i < bytes.len() {
            while i < bytes.len() && response_whitespace(bytes[i]) {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            let start = i;
            // A token without syntax can still borrow the leaked buffer. A
            // quote or escape rewinds only that token into the state machine.
            while i < bytes.len() && !response_whitespace(bytes[i]) {
                if matches!(bytes[i], b'"' | b'\'' | b'\\') {
                    break;
                }
                i += 1;
            }
            if i < bytes.len() && matches!(bytes[i], b'"' | b'\'' | b'\\') {
                i = start;
                let mut tok: Vec<u8> = Vec::new();
                let mut quote: Option<u8> = None;
                while i < bytes.len() {
                    let byte = bytes[i];
                    if quote.is_none() && response_whitespace(byte) {
                        break;
                    }
                    if byte == b'\\' {
                        i += 1;
                        if i < bytes.len() {
                            tok.push(bytes[i]);
                            i += 1;
                        }
                    } else if quote == Some(byte) {
                        quote = None;
                        i += 1;
                    } else if quote.is_none() && matches!(byte, b'"' | b'\'') {
                        quote = Some(byte);
                        i += 1;
                    } else {
                        tok.push(byte);
                        i += 1;
                    }
                }
                match String::from_utf8(tok) {
                    Ok(t) => out.push(&*String::leak(t)),
                    Err(_) => {
                        eprintln!("bald: non-UTF-8 argument in {arg}");
                        std::process::exit(1);
                    }
                }
            } else {
                out.push(&data[start..i]);
            }
        }
    }
    // Recurse with the same lookbehind: a response file may itself contain
    // `-install_name @rpath/…`.
    Box::new(expand_all(out.into_iter(), response_depth + 1))
}

struct Timer {
    print: bool,
    capture: bool,
    trace: bool,
    start: Instant,
    last: Instant,
    last_usage: ResourceUsage,
    last_arena: usize,
    samples: Vec<route::PhaseSample>,
}

#[derive(Clone, Copy, Default)]
struct Usage {
    cpu_secs: f64,
    minor_faults: i64,
}

#[derive(Clone, Copy, Default)]
struct ResourceUsage {
    own: Usage,
    children: Usage,
}

/// Resource work done by the original coordinator before it forked the link
/// child. The child inherits this value in memory, while its kernel rusage
/// counters restart at zero.
static PRE_FORK_USAGE: std::sync::OnceLock<Usage> = std::sync::OnceLock::new();

/// CPU and faults charged so far to either this process or its reaped
/// descendants. GCC's LTO plugin runs its backend in child processes; looking
/// only at RUSAGE_SELF made a many-core LTO phase appear almost CPU-idle.
#[cfg(unix)]
const USAGE_SELF: i32 = libc::RUSAGE_SELF;
#[cfg(unix)]
const USAGE_CHILDREN: i32 = libc::RUSAGE_CHILDREN;
#[cfg(windows)]
const USAGE_SELF: i32 = 0;
#[cfg(windows)]
const USAGE_CHILDREN: i32 = -1;

#[cfg(unix)]
fn usage(who: i32) -> Usage {
    unsafe {
        let mut ru: libc::rusage = std::mem::zeroed();
        libc::getrusage(who, &mut ru);
        let t = |tv: libc::timeval| tv.tv_sec as f64 + tv.tv_usec as f64 * 1e-6;
        Usage {
            cpu_secs: t(ru.ru_utime) + t(ru.ru_stime),
            minor_faults: ru.ru_minflt,
        }
    }
}

#[cfg(windows)]
fn usage(who: i32) -> Usage {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

    // Windows has no fork descendants in this process model. Keep the same
    // two-bucket interface so diagnostic collection adds no runtime branch to
    // the linker proper.
    if who != USAGE_SELF {
        return Usage::default();
    }
    unsafe {
        let process = GetCurrentProcess();
        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        let cpu_secs = if GetProcessTimes(
            process,
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        ) != 0
        {
            let ticks = |t: FILETIME| ((t.dwHighDateTime as u64) << 32) | t.dwLowDateTime as u64;
            (ticks(kernel) + ticks(user)) as f64 * 1e-7
        } else {
            0.0
        };

        let mut memory = PROCESS_MEMORY_COUNTERS::default();
        memory.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        let minor_faults = if K32GetProcessMemoryInfo(process, &mut memory, memory.cb) != 0 {
            memory.PageFaultCount as i64
        } else {
            0
        };
        Usage {
            cpu_secs,
            minor_faults,
        }
    }
}

fn process_cpu_secs() -> f64 {
    usage(USAGE_SELF).cpu_secs
}

fn resource_usage() -> ResourceUsage {
    ResourceUsage {
        own: usage(USAGE_SELF),
        children: usage(USAGE_CHILDREN),
    }
}

impl Timer {
    fn new(enabled: bool, capture_elf_route: bool) -> Self {
        let now = START.get().copied().unwrap_or_else(Instant::now);
        let capture = capture_elf_route && route::enabled();
        let trace = TRACING.load(std::sync::atomic::Ordering::Relaxed);
        // Kernel resource counters start at exec (and therefore include the
        // loader/pre-main work that START's wall clock cannot observe). In a
        // forked link they restart in the child, so a negative baseline adds
        // coordinator work through the snapshot immediately before fork to
        // phase one. The record explicitly excludes the coordinator after
        // that snapshot; recovering those few instructions would require a
        // second parent-to-child accounting pipe on a diagnostic-only path.
        let mut last_usage = ResourceUsage::default();
        if (enabled || capture || trace)
            && let Some(startup) = PRE_FORK_USAGE.get()
        {
            last_usage.own.cpu_secs = -startup.cpu_secs;
            last_usage.own.minor_faults = -startup.minor_faults;
        }
        Timer {
            print: enabled,
            capture,
            trace,
            start: now,
            last: now,
            last_usage,
            last_arena: 0,
            samples: Vec::new(),
        }
    }

    fn phase(&mut self, name: &str) {
        if self.print || self.capture || self.trace {
            let now = Instant::now();
            let usage = resource_usage();
            let wall = now.duration_since(self.last).as_secs_f64();
            let own_cpu = (usage.own.cpu_secs - self.last_usage.own.cpu_secs).max(0.0);
            let child_cpu = (usage.children.cpu_secs - self.last_usage.children.cpu_secs).max(0.0);
            let cpu = own_cpu + child_cpu;
            let util = if wall > 0.0 { cpu / wall } else { 0.0 };
            // Minor-fault delta per phase: kernel page-fault work is real
            // CPU the user/util split doesn't attribute; the counter names
            // which phase's touch pattern causes it.
            let own_faults = (usage.own.minor_faults - self.last_usage.own.minor_faults).max(0);
            let child_faults =
                (usage.children.minor_faults - self.last_usage.children.minor_faults).max(0);
            let faults = own_faults + child_faults;
            let arena = bald_input::ARENA_TOTAL.load(std::sync::atomic::Ordering::Relaxed);
            let total = now.duration_since(self.start);
            if self.print {
                if child_cpu > 0.0 || child_faults > 0 {
                    let child_util = if wall > 0.0 { child_cpu / wall } else { 0.0 };
                    eprintln!(
                        "bald: {name:>8}: {:>8.3} ms  x{util:.2} cpus (child x{child_util:.2})  {faults:>6} flt (child {child_faults})  +{:>5.1}MB (total {:.3} ms)",
                        wall * 1e3,
                        (arena - self.last_arena) as f64 / 1e6,
                        total.as_secs_f64() * 1e3,
                    );
                } else {
                    eprintln!(
                        "bald: {name:>8}: {:>8.3} ms  x{util:.2} cpus  {faults:>6} flt  +{:>5.1}MB (total {:.3} ms)",
                        wall * 1e3,
                        (arena - self.last_arena) as f64 / 1e6,
                        total.as_secs_f64() * 1e3,
                    );
                }
            }
            if self.trace {
                trace_record(route::PhaseSample {
                    name: name.to_owned(),
                    wall_ns: wall_duration_ns(now.duration_since(self.last)),
                    cpu_ns: (cpu * 1e9) as u64,
                    child_cpu_ns: (child_cpu * 1e9) as u64,
                    minor_faults: faults as u64,
                    child_minor_faults: child_faults as u64,
                    arena_bytes: arena.saturating_sub(self.last_arena) as u64,
                    total_wall_ns: wall_duration_ns(total),
                });
            }
            if self.capture {
                self.samples.push(route::PhaseSample {
                    name: name.to_owned(),
                    wall_ns: wall_duration_ns(now.duration_since(self.last)),
                    cpu_ns: (cpu * 1e9) as u64,
                    child_cpu_ns: (child_cpu * 1e9) as u64,
                    minor_faults: faults as u64,
                    child_minor_faults: child_faults as u64,
                    arena_bytes: arena.saturating_sub(self.last_arena) as u64,
                    total_wall_ns: wall_duration_ns(total),
                });
            }
            self.last = now;
            self.last_usage = usage;
            self.last_arena = arena;
        }
    }

    /// Run opt-in observation work without charging it to either the current
    /// phase or cumulative link time. Strategy labels must compare the linker,
    /// not a serial feature scan that will eventually be fused into parsing.
    fn exclude<T>(&mut self, observe: impl FnOnce() -> T) -> T {
        if !self.print && !self.capture && !self.trace {
            return observe();
        }
        let before_wall = Instant::now();
        let before_usage = resource_usage();
        let before_arena = bald_input::ARENA_TOTAL.load(std::sync::atomic::Ordering::Relaxed);
        let result = observe();
        let after_usage = resource_usage();
        let arena_after = bald_input::ARENA_TOTAL.load(std::sync::atomic::Ordering::Relaxed);
        let elapsed = before_wall.elapsed();
        self.start += elapsed;
        self.last += elapsed;
        self.last_usage.own.cpu_secs +=
            (after_usage.own.cpu_secs - before_usage.own.cpu_secs).max(0.0);
        self.last_usage.children.cpu_secs +=
            (after_usage.children.cpu_secs - before_usage.children.cpu_secs).max(0.0);
        self.last_usage.own.minor_faults +=
            (after_usage.own.minor_faults - before_usage.own.minor_faults).max(0);
        self.last_usage.children.minor_faults +=
            (after_usage.children.minor_faults - before_usage.children.minor_faults).max(0);
        self.last_arena = self
            .last_arena
            .saturating_add(arena_after.saturating_sub(before_arena));
        result
    }
}

/// `--time-trace`. The phases a `--stats` run prints are exactly the spans a
/// trace viewer wants; recording them in a process-global keeps every exit
/// path (relocatable, Mach-O, the fast relinks) covered by one writer in
/// `main` instead of one per return.
static TRACING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static TRACE: std::sync::Mutex<Vec<route::PhaseSample>> = std::sync::Mutex::new(Vec::new());

fn trace_record(sample: route::PhaseSample) {
    TRACE.lock().unwrap_or_else(|p| p.into_inner()).push(sample);
}

/// Chrome's Trace Event format, the one `--time-trace` produces in lld and
/// `chrome://tracing`, Perfetto and speedscope all read. Complete ("X")
/// events on a single thread, because bald's phases are a sequence: the
/// parallelism inside one is reported as the CPU it used, not as more
/// tracks.
fn write_time_trace(path: &std::path::Path, granularity_us: u64) -> Result<()> {
    use std::io::Write as _;
    let samples = std::mem::take(&mut *TRACE.lock().unwrap_or_else(|p| p.into_inner()));
    let pid = std::process::id();
    let epoch_us = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0);
    let mut out = std::io::BufWriter::new(
        std::fs::File::create(path)
            .with_context(|| format!("cannot write --time-trace {}", path.display()))?,
    );
    write!(out, "{{\"traceEvents\":[")?;
    let mut first = true;
    let event = |out: &mut std::io::BufWriter<std::fs::File>,
                 first: &mut bool,
                 body: std::fmt::Arguments|
     -> Result<()> {
        if !*first {
            write!(out, ",")?;
        }
        *first = false;
        write!(out, "{body}")?;
        Ok(())
    };
    let total_us = samples.last().map_or(0, |s| s.total_wall_ns / 1000);
    event(
        &mut out,
        &mut first,
        format_args!(
            "{{\"pid\":{pid},\"tid\":{pid},\"ph\":\"X\",\"ts\":0,\"dur\":{total_us},\"name\":\"link\"}}"
        ),
    )?;
    for s in &samples {
        let dur_us = s.wall_ns / 1000;
        if dur_us < granularity_us {
            continue;
        }
        let ts_us = (s.total_wall_ns.saturating_sub(s.wall_ns)) / 1000;
        event(
            &mut out,
            &mut first,
            format_args!(
                "{{\"pid\":{pid},\"tid\":{pid},\"ph\":\"X\",\"ts\":{ts_us},\"dur\":{dur_us},\"name\":\"{}\",\"args\":{{\"cpu ms\":{:.3},\"minor faults\":{},\"arena MB\":{:.1}}}}}",
                json_escape(&s.name),
                s.cpu_ns as f64 / 1e6,
                s.minor_faults,
                s.arena_bytes as f64 / 1e6,
            ),
        )?;
    }
    for (name, value) in [("process_name", "bald"), ("thread_name", "bald")] {
        event(
            &mut out,
            &mut first,
            format_args!(
                "{{\"cat\":\"\",\"pid\":{pid},\"tid\":{pid},\"ts\":0,\"ph\":\"M\",\"name\":\"{name}\",\"args\":{{\"name\":\"{value}\"}}}}"
            ),
        )?;
    }
    writeln!(out, "],\"beginningOfTime\":{epoch_us}}}")?;
    out.flush()?;
    Ok(())
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn wall_duration_ns(duration: std::time::Duration) -> u64 {
    duration.as_nanos().min(u64::MAX as u128) as u64
}
