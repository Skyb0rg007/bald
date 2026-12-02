#![forbid(unsafe_code)]
use anyhow::{Context, Result, ensure};
use bald_error::implementation::{io_context_message, literal, message, missing, missing_message};
use bald_wasm_binary::build_id;
use bald_wasm_options::{Options, OutputKind, Threading, Unresolved};
use std::path::PathBuf;
fn trim_allowlist(line: &str) -> &str {
    let bytes = line.as_bytes();
    let padding = |b: &u8| *b == b' ' || b.wrapping_sub(b'\t') <= b'\r' - b'\t';
    let start = bytes.iter().take_while(|b| padding(b)).count();
    let end = bytes[start..].iter().rposition(|b| !padding(b)).map_or(start, |at| start + at + 1);
    // Only single-byte ASCII padding is removed, preserving UTF-8 boundaries.
    &line[start..end]
}
fn option_key(key: &str) -> &str {
    const GNU: &[&str] = &[
        "--Bsymbolic",
        "--Bdynamic",
        "--Bstatic",
        "--allow-multiple-definition",
        "--no-allow-multiple-definition",
        "--build-id",
        "--color-diagnostics",
        "--no-color-diagnostics",
        "--compress-relocations",
        "--demangle",
        "--no-demangle",
        "--emit-relocs",
        "--error-unresolved-symbols",
        "--export-dynamic",
        "--no-export-dynamic",
        "--end-lib",
        "--entry",
        "--fatal-warnings",
        "--no-fatal-warnings",
        "--gc-sections",
        "--no-gc-sections",
        "--help",
        "--mllvm",
        "--Map",
        "--noinhibit-exec",
        "--pie",
        "--no-pie",
        "--print-gc-sections",
        "--no-print-gc-sections",
        "--print-map",
        "--relocatable",
        "--rpath",
        "--rsp-quoting",
        "--shared",
        "--stack-first",
        "--no-stack-first",
        "--start-lib",
        "--strip-all",
        "--strip-debug",
        "--threads",
        "--trace",
        "--trace-symbol",
        "--undefined",
        "--unresolved-symbols",
        "--verbose",
        "--version",
        "--warn-unresolved-symbols",
        "--wrap",
        "--allow-undefined",
        "--import-undefined",
        "--allow-undefined-file",
        "--export",
        "--export-if-defined",
        "--keep-section",
        "--soname",
        "--whole-archive",
        "--no-whole-archive",
        "--features",
        "--extra-features",
        "--call_shared",
        "--dy",
        "--dn",
        "--non_shared",
        "--static",
        "--disable-verify",
        "--save-temps",
    ];
    match key {
        "-E" => "--export-dynamic",
        "-V" => "-v",
        "--library" | "-library" => "-l",
        "--library-path" | "-library-path" => "-L",
        _ => GNU.iter().copied().find(|name| &name[1..] == key).unwrap_or(key),
    }
}

fn integer<T: std::str::FromStr>(text: &str) -> Result<T> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(message(format!("number expected: {text}")));
    }
    text.parse().map_err(|_| message(format!("number expected: {text}")))
}
fn lto_level(text: &str) -> Result<u8> {
    let level = integer::<u8>(text).context("invalid LTO optimization level")?;
    if level > 3 {
        return Err(literal("LTO optimization level must be 0 through 3"));
    }
    Ok(level)
}

fn codegen_level(text: &str) -> Result<u8> {
    let level = integer::<u8>(text)?;
    if level > 3 {
        return Err(literal("LTO code-generation level must be 0 through 3"));
    }
    Ok(level)
}
/// Read a -z value as wasm-ld does, with a C-style radix prefix: 0x, 0b,
/// 0o or a leading 0.
fn auto_radix(text: &str) -> Result<u64> {
    bald_args_spelling::numbers::llvm_unsigned(text, 0).ok_or_else(|| message(format!("invalid number: {text}")))
}

fn feature_list(text: &str) -> std::collections::BTreeSet<String> {
    text.split(',').filter(|s| !s.is_empty()).map(str::to_owned).collect()
}
/// The first candidate for `-l name` that exists. Those tried before it go
/// to `misses`.
fn library(name: &str, search: &[PathBuf], shared: bool, misses: &mut Vec<PathBuf>) -> Result<PathBuf> {
    let filenames = if let Some(exact) = name.strip_prefix(':') {
        vec![exact.to_owned()]
    } else if shared {
        vec![format!("lib{name}.so"), format!("lib{name}.a")]
    } else {
        vec![format!("lib{name}.a")]
    };
    for candidate in search.iter().flat_map(|dir| filenames.iter().map(move |name| dir.join(name))) {
        if candidate.is_file() {
            return Ok(candidate);
        }
        misses.push(candidate);
    }
    Err(message(format!("cannot find library {name}")))
}
/// A command-line input: a file, or a `-l` name searched for once the link
/// mode is known.
enum Named {
    Path(PathBuf),
    Library(String),
}
/// Whether objects at these paths carry debug information; `None` when none
/// could be read (see `bald_debug_probe::sample`).
pub type DebugProbe = fn(&[&std::path::Path]) -> Option<bool>;

pub const HELP: &str = include_str!("help.txt");
pub type InputProbe = fn(&mut dyn Iterator<Item = &std::path::Path>) -> bool;
type Parsed = Option<(Options, bald_args_diagnostics::Diagnostics)>;

pub fn parse(args: &[&str], process_lifetime: bool) -> Result<Option<(Options, bald_args_diagnostics::Diagnostics)>> {
    parse_with(args, process_lifetime, None, true, None, None)
}

/// A link's parse: [`parse`], with the incremental layout as
/// `BALD_INCREMENTAL` asks where the command line gives no
/// `--[no-]incremental`; otherwise by default only when
/// `bald_env::default_incremental`, and then only if the link's objects
/// carry debug information. [`parse`] reads no input to decide.
pub fn parse_link(
    args: &[&str],
    process_lifetime: bool,
) -> Result<Option<(Options, bald_args_diagnostics::Diagnostics)>> {
    let probe: DebugProbe = |paths| bald_debug_probe::sample(paths.iter().copied());
    parse_with(args, process_lifetime, bald_env::incremental(), bald_env::default_incremental(), Some(probe), None)
}

/// Speculatively parse a command whose inputs may establish a Wasm link.
pub fn parse_detected(args: &[&str], process_lifetime: bool, probe: InputProbe) -> Option<Result<Parsed>> {
    let mut detected = false;
    let debug = |paths: &[&std::path::Path]| bald_debug_probe::sample(paths.iter().copied());
    let result = parse_with(
        args,
        process_lifetime,
        bald_env::incremental(),
        bald_env::default_incremental(),
        Some(debug),
        Some((probe, &mut detected)),
    );
    detected.then_some(result)
}

fn parse_with(
    args: &[&str],
    process_lifetime: bool,
    requested_incremental: Option<bool>,
    default_incremental: bool,
    debug_info: Option<DebugProbe>,
    probe: Option<(InputProbe, &mut bool)>,
) -> Result<Option<(Options, bald_args_diagnostics::Diagnostics)>> {
    let mut opts =
        Options { reproduce: bald_env::get(bald_env::Var::LldReproduce).map(PathBuf::from), ..Options::default() };
    let mut explicit_output = false;
    let mut repro = false;
    let mut explicit_table_base = false;
    opts.lto_adapter.process_lifetime = process_lifetime;
    let original_args = args;
    let mut native_args = Vec::new();
    let mut native = bald_native_argv::Parse::default();
    if args.first() == Some(&bald_native_argv::HEADER) {
        native_args.extend_from_slice(args);
        native = bald_native_argv::Parse::prepare(&mut native_args);
    }
    let mut args = if native.active() { native_args.as_slice() } else { args }.iter().copied();
    let mut search = Vec::<PathBuf>::new();
    let mut whole = false;
    let mut start_lib = None;
    let mut allow_all_undefined = false;
    let mut allow_muldefs = false;
    let mut static_libraries = None;
    let mut explicit_gc = None;
    // BALD_INCREMENTAL, which `--[no-]incremental` overrides.
    let mut explicit_incremental = requested_incremental;
    let mut explicit_merge_data_segments = None;
    let mut explicit_entry = false;
    let mut explicit_export_dynamic = None;
    let (mut named_memory_import, mut named_memory_export) = (None, None);
    let mut explicit_memory_export = false;
    let mut unknown_z = Vec::new();
    // The inputs in command-line order, with whether each is in a
    // --whole-archive span.
    let mut inputs = Vec::<(Named, bool)>::new();
    let (mut relocatable, mut shared, mut pie) = (false, false, false);
    let (mut shared_memory, mut cooperative_threading) = (false, false);
    let mut print_version = false;
    let (mut invalid_thread_jobs, mut explicit_lto_jobs) = (None, false);
    // The -Bstatic/-Bdynamic state at each input; an argument that adds
    // inputs never changes the state.
    let mut input_modes = Vec::new();
    let mut option_error = None;
    while let Some(arg) = args.next() {
        input_modes.resize(inputs.len(), static_libraries);
        if let Some(path) = native.file(arg).map_err(anyhow::Error::msg)? {
            opts.direct_inputs.push((arg.as_ptr() as usize, arg.len()));
            inputs.push((Named::Path(path), whole));
            continue;
        }
        // wasm-ld skips an empty argument (`-Wl,` leaves one).
        if arg.is_empty() {
            continue;
        }
        // A joined short option keeps an `=` in its value: `-o=out` names `=out`.
        let joined_eq = ["-o=", "-e=", "-u=", "-l=", "-L=", "-y="].iter().find(|prefix| arg.starts_with(**prefix));
        let (key, inline) = match joined_eq {
            Some(prefix) => (&arg[..2], Some(&arg[prefix.len() - 1..])),
            None => arg.split_once('=').map_or((arg, None), |(k, v)| (k, Some(v))),
        };
        let key = option_key(key);
        let (key, inline) = ["-o", "-O", "-e", "-z", "-m", "-L", "-l", "-u", "-y"]
            .into_iter()
            .find(|prefix| key.starts_with(prefix) && key.len() > prefix.len())
            .map_or((key, inline), |prefix| (prefix, Some(&arg[prefix.len()..])));
        match (|| -> Result<bool> {
            if inline.is_some()
                && matches!(
                    key,
                    "--verbose"
                        | "--print-map"
                        | "-M"
                        | "--trace"
                        | "-t"
                        | "--time"
                        | "--stats"
                        | "--perf"
                        | "-perf"
                        | "--repro"
                        | "-repro"
                        | "--fork"
                        | "-fork"
                        | "--no-fork"
                        | "-no-fork"
                        | "--incremental"
                        | "--no-incremental"
                        | "--no-threads"
                        | "--print-gc-sections"
                        | "--no-print-gc-sections"
                        | "-r"
                        | "--relocatable"
                        | "--shared"
                        | "-shared"
                        | "--pie"
                        | "-pie"
                        | "--no-pie"
                        | "--Bsymbolic"
                        | "-Bsymbolic"
                        | "--demangle"
                        | "--no-demangle"
                        | "--Bstatic"
                        | "-Bstatic"
                        | "--static"
                        | "-static"
                        | "--non_shared"
                        | "-non_shared"
                        | "--dn"
                        | "-dn"
                        | "--Bdynamic"
                        | "-Bdynamic"
                        | "--call_shared"
                        | "-call_shared"
                        | "--dy"
                        | "-dy"
                        | "--experimental-pic"
                        | "--check-features"
                        | "--no-check-features"
                        | "--merge-data-segments"
                        | "--no-merge-data-segments"
                        | "--shared-memory"
                        | "--cooperative-threading"
                        | "--compress-relocations"
                        | "--no-growable-memory"
                        | "--emit-relocs"
                        | "--noinhibit-exec"
                        | "--allow-multiple-definition"
                        | "--no-allow-multiple-definition"
                        | "--save-temps"
                        | "--thinlto-emit-index-files"
                        | "--thinlto-emit-imports-files"
                        | "--lto-debug-pass-manager"
                        | "--disable-verify"
                        | "--stack-first"
                        | "--no-stack-first"
                        | "--help"
                        | "--help-all"
                        | "--help-hidden"
                        | "-h"
                        | "--version"
                        | "-v"
                        | "--export-dynamic"
                        | "--no-export-dynamic"
                        | "--fatal-warnings"
                        | "--no-fatal-warnings"
                        | "--no-shlib-sigcheck"
                        | "--no-color-diagnostics"
                        | "--warn-unresolved-symbols"
                        | "--error-unresolved-symbols"
                        | "--no-warnings"
                        | "--no-export-memory"
                        | "--import-table"
                        | "--export-table"
                        | "--growable-table"
                        | "--no-entry"
                        | "--export-all"
                        | "--allow-undefined"
                        | "--import-undefined"
                        | "--gc-sections"
                        | "--no-gc-sections"
                        | "--start-lib"
                        | "--end-lib"
                        | "--whole-archive"
                        | "--no-whole-archive"
                        | "--strip-all"
                        | "-s"
                        | "--strip-debug"
                        | "-S"
                )
            {
                return Err(message(format!("unknown argument: {arg}")));
            }
            let mut value = || {
                if inline.is_none() && !bald_args_spelling::wasm::separate_value(arg) {
                    return Err(message(format!("unknown argument: {arg}")));
                }
                let missing = || missing_message(format!("missing value for {key}"));
                let text = inline.or_else(|| args.next()).ok_or_else(missing)?;
                if text.is_empty() && matches!(key, "--lto-adapter" | "--lto-library" | "--lto-backend") {
                    return Err(message(format!("{key}: path is empty")));
                }
                Ok(text)
            };
            match key {
                "--reproduce" => opts.reproduce = Some(value()?.into()),
                "--repro" | "-repro" => repro = true,
                "--dependency-file" | "-dependency-file" => {
                    let path = value()?;
                    opts.dependency_file = (!path.is_empty()).then(|| path.into());
                }
                "--verbose" => opts.verbose = true,
                "--rsp-quoting" => ensure!(matches!(value()?, "posix" | "windows"), "invalid response-file quoting"),
                "--Map" | "-Map" => {
                    let path = value()?;
                    if !opts.print_map {
                        opts.map = (!path.is_empty()).then(|| path.into());
                    }
                }
                "--print-map" | "-M" => {
                    opts.print_map = true;
                    opts.map = None;
                }
                "--wrap" | "-wrap" => {
                    let name = value()?;
                    if opts.wrap.insert(name.to_owned()) {
                        opts.wrap_order.push(name.to_owned());
                    }
                }
                "--trace" | "-t" => opts.trace = true,
                "--time" => opts.time = true,
                "--stats" | "--perf" | "-perf" => opts.stats = true,
                "--fork" | "-fork" | "--no-fork" | "-no-fork" => {
                    opts.fork = matches!(key, "--fork" | "-fork");
                    opts.relink_ignored_args.push(original_args.len() - args.len() - 1);
                }
                "--incremental" => explicit_incremental = Some(true),
                "--no-incremental" => explicit_incremental = Some(false),
                "--time-trace" => opts.time_trace = Some(inline.map_or_else(PathBuf::new, PathBuf::from)),
                "--trace-symbol" | "-y" => {
                    opts.trace_symbols.insert(value()?.to_owned());
                }
                "--why-extract" => {
                    let path = value()?;
                    opts.why_extract = (!path.is_empty()).then(|| path.into());
                }
                "--print-gc-sections" => opts.print_gc = true,
                "--no-print-gc-sections" => opts.print_gc = false,
                "--build-id" => opts.build_id = build_id::BuildId::parse(inline.unwrap_or("fast"))?,
                "-O" => {
                    opts.optimize = (bald_args_spelling::numbers::llvm_signed(value()?, 10)
                        .context("invalid optimization level")? as u32)
                        .min(255) as u8
                }
                "-mllvm" | "--mllvm" => {
                    // LLVM's option parser runs on every link, LTO or not.
                    let option = value()?;
                    anyhow::ensure!(option.starts_with('-'), "-mllvm: Unknown command line argument '{option}'");
                    if let Some(level) =
                        option.strip_prefix("-O").filter(|level| matches!(*level, "0" | "1" | "2" | "3"))
                    {
                        opts.lto_optimization = Some(lto_level(level)?);
                    } else {
                        opts.llvm_args.push(option.to_owned());
                    }
                }
                "--page-size" => {
                    opts.page_size = integer(value()?).context("invalid memory page size")?;
                    ensure!(matches!(opts.page_size, 1 | 65536), "memory page size must be 1 or 65536");
                }
                "--initial-heap" => opts.initial_heap = integer(value()?).context("invalid initial heap")?,
                "-r" | "--relocatable" => {
                    relocatable = true;
                }
                "--shared" | "-shared" => {
                    shared = true;
                }
                "--pie" | "-pie" => pie = true,
                "--no-pie" => pie = false,
                "--Bsymbolic" | "-Bsymbolic" => opts.symbolic = true,
                "--soname" | "-soname" => opts.soname = Some(value()?.to_owned()),
                "--demangle" => opts.demangle = true,
                "--no-demangle" => opts.demangle = false,
                "--rpath" | "-rpath" => opts.runtime_paths.push(value()?.to_owned()),
                "--Bstatic" | "-Bstatic" | "--static" | "-static" | "--non_shared" | "-non_shared" | "--dn" | "-dn" => {
                    static_libraries = Some(true)
                }
                "--Bdynamic" | "-Bdynamic" | "--call_shared" | "-call_shared" | "--dy" | "-dy" => {
                    static_libraries = Some(false)
                }
                "--experimental-pic" => {}
                "--check-features" => opts.check_features = true,
                "--no-check-features" => opts.check_features = false,
                "--features" => opts.features = Some(feature_list(value()?)),
                "--extra-features" => opts.extra_features = feature_list(value()?),
                "--merge-data-segments" => explicit_merge_data_segments = Some(true),
                "--no-merge-data-segments" => explicit_merge_data_segments = Some(false),
                "--shared-memory" => shared_memory = true,
                "--cooperative-threading" => cooperative_threading = true,
                "--compress-relocations" => opts.compress_relocations = true,
                "--no-growable-memory" => opts.no_growable_memory = true,
                "--table-base" => {
                    explicit_table_base = true;
                    opts.table_base = integer(value()?).context("invalid table base")?;
                }
                "--keep-section" => {
                    opts.keep_sections.insert(value()?.to_owned());
                }
                "--emit-relocs" => opts.emit_relocs = true,
                "--noinhibit-exec" => opts.no_inhibit_exec = true,
                "--allow-multiple-definition" => opts.allow_multiple_definition = true,
                "--no-allow-multiple-definition" => opts.allow_multiple_definition = false,
                "--lto-O" => opts.lto_optimization = Some(lto_level(value()?)?),
                "--lto-adapter" => opts.lto_adapter.helper = Some(value()?.into()),
                "--cache" => opts.cache = Some(bald_env::check_cache_option(value()?).map_err(message)?.to_owned()),
                "--lto-CGO" => opts.lto_adapter.codegen_level = Some(codegen_level(value()?)?),
                "--lto-partitions" => {
                    let n = bald_lld_lto_options::lto_partitions(value()?)?;
                    opts.lto_adapter.partitions = Some(n as usize);
                }
                "--save-temps" => opts.lto_adapter.save_temps = true,
                "--thinlto-cache-policy" => opts.lto_adapter.cache_policy = Some(value()?.into()),
                "--thinlto-emit-index-files" => opts.lto_adapter.emit_indexes = true,
                "--thinlto-emit-imports-files" => opts.lto_adapter.emit_imports = true,
                "--thinlto-index-only" => {
                    opts.lto_adapter.index_only = true;
                    opts.lto_adapter.linked_objects = inline.map(Into::into);
                }
                "--thinlto-prefix-replace" => {
                    let s = value()?;
                    ensure!(
                        (2..=3).contains(&s.split(';').count()),
                        "ThinLTO prefix replacement requires OLD;NEW[;NATIVE]"
                    );
                    opts.lto_adapter.prefix_replace = Some(s.into());
                }
                "--thinlto-object-suffix-replace" => {
                    let s = value()?;
                    ensure!(s.split(';').count() == 2, "ThinLTO suffix replacement requires OLD;NEW");
                    opts.lto_adapter.suffix_replace = Some(s.into());
                }
                "--lto-debug-pass-manager" => opts.lto_adapter.debug_pass_manager = true,
                "--disable-verify" => opts.llvm_args.push("-disable-llvm-verifier".into()),
                "--lto-obj-path" => opts.lto_object = Some(value()?.into()),
                "--thinlto-jobs" => {
                    explicit_lto_jobs = true;
                    let jobs = value()?;
                    opts.lto_threads = if jobs == "all" {
                        Some(std::thread::available_parallelism()?.get())
                    } else {
                        let n = integer(jobs).context("invalid ThinLTO job count")?;
                        (n != 0).then_some(n)
                    };
                }
                "--lto-library" => opts.lto_library = Some(value()?.into()),
                "--lto-backend" => opts.lto_backend = Some(value()?.into()),
                "--thinlto-cache-dir" => opts.lto_cache = Some(value()?.into()),
                "--stack-first" => opts.stack_first = true,
                "--no-stack-first" => opts.stack_first = false,
                "--global-base" => {
                    // As in wasm-ld, a zero base is no base: data starts at its
                    // default address.
                    let base = integer(value()?).context("invalid global base")?;
                    opts.global_base = (base != 0).then_some(base);
                }
                "--help" | "--help-all" | "--help-hidden" | "-h" => {
                    if probe.is_none() {
                        print!("{HELP}");
                    }
                    return Ok(true);
                }
                "--version" => {
                    if probe.is_none() {
                        print!("{}", bald_args_gnu_defaults::lld_version(false));
                    }
                    return Ok(true);
                }
                // As in wasm-ld, -v prints the version and still links; only
                // a command line without input files stops there.
                "-v" => {
                    print_version = true;
                }
                "-m" => {
                    opts.memory64 = Some(match value()? {
                        "wasm32" => false,
                        "wasm64" => true,
                        _ => return Err(literal("unsupported WebAssembly emulation")),
                    })
                }
                "-mwasm32" => opts.memory64 = Some(false),
                "-mwasm64" => opts.memory64 = Some(true),
                "-o" | "--output" => {
                    explicit_output = true;
                    opts.output = native.output(value()?).map_err(message)?;
                }
                "--undefined" | "-u" => opts.undefined.push(value()?.to_owned()),
                "--export-dynamic" => explicit_export_dynamic = Some(true),
                "--no-export-dynamic" => explicit_export_dynamic = Some(false),
                "--fatal-warnings" => opts.fatal_warnings = true,
                "--no-fatal-warnings" => opts.fatal_warnings = false,
                "--no-shlib-sigcheck" => opts.check_shared_signatures = false,
                "--error-limit" => {
                    opts.error_limit = bald_args_spelling::numbers::llvm_signed(value()?, 10)
                        .ok_or_else(|| literal("invalid error limit"))? as usize
                }
                "--color-diagnostics" => {
                    use std::io::IsTerminal;
                    opts.color_diagnostics = match inline.unwrap_or("always") {
                        "always" => true,
                        "never" => false,
                        "auto" => std::io::stderr().is_terminal(),
                        _ => return Err(literal("invalid diagnostics color mode")),
                    };
                }
                "--no-color-diagnostics" => opts.color_diagnostics = false,
                "--warn-unresolved-symbols" => opts.warn_unresolved = true,
                "--error-unresolved-symbols" => opts.warn_unresolved = false,
                "--no-warnings" => opts.no_warnings = true,
                "--export" => opts.exports.push(value()?.to_owned()),
                "--export-if-defined" => opts.export_if_defined.push(value()?.to_owned()),
                "--import-memory" => {
                    opts.import_memory = Some(("env".into(), "memory".into()));
                    if let Some(v) = inline {
                        // Like wasm-ld 22+, a bare name imports from `env`.
                        let (module, name) = v.split_once(',').unwrap_or(("env", v));
                        named_memory_import = Some((module.into(), name.into()));
                    }
                }
                "--export-memory" => {
                    explicit_memory_export = true;
                    opts.export_memory = Some("memory".into());
                    if let Some(name) = inline {
                        named_memory_export = Some(name.into());
                    }
                }
                "--import-table" => opts.import_table = true,
                "--export-table" => opts.export_table = true,
                "--growable-table" => opts.growable_table = true,
                "--entry" | "-e" => {
                    explicit_entry = true;
                    // As in wasm-ld, an empty entry is no entry (--no-entry).
                    opts.entry = Some(value()?.to_owned()).filter(|entry| !entry.is_empty());
                }
                "--threads" | "--no-threads" => {
                    let text = if key == "--no-threads" { "1" } else { value()? };
                    let n = usize::try_from(auto_radix(text).context("invalid thread count")?)?;
                    invalid_thread_jobs = bald_args_spelling::numbers::llvm_unsigned(text, 10)
                        .and_then(|n| u32::try_from(n).ok())
                        .is_none()
                        .then_some(text);
                    ensure!(n != 0, "thread count must be positive");
                    ensure!(
                        n <= bald_env::MAX_THREADS,
                        "--threads: expected a count in 1..={}, got {text}",
                        bald_env::MAX_THREADS
                    );
                    opts.threads = Some(n);
                }
                "--no-entry" => {
                    explicit_entry = true;
                    opts.entry = None;
                }
                "--export-all" => opts.export_all = true,
                "--allow-undefined" => {
                    allow_all_undefined = true;
                    opts.allow_undefined = true;
                    opts.unresolved = Unresolved::IgnoreAll;
                }
                "--import-undefined" => opts.allow_undefined = true,
                "--unresolved-symbols" => match value()? {
                    "report-all" => opts.unresolved = Unresolved::ReportAll,
                    "ignore-all" => opts.unresolved = Unresolved::IgnoreAll,
                    "import-dynamic" => opts.unresolved = Unresolved::ImportDynamic,
                    v => {
                        return Err(message(format!("unsupported unresolved-symbol policy: {v}")));
                    }
                },
                "--allow-undefined-file" => {
                    let path = value()?;
                    opts.aux_files.push(path.into());
                    let text = std::fs::read_to_string(path)
                        .map_err(|error| io_context_message(error, format!("reading {path}")))?;
                    opts.aux_hash = (text.bytes()).fold(opts.aux_hash.rotate_left(5) ^ 0xff, |h, b| {
                        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01B3)
                    });
                    opts.allowed_undefined
                        .extend(text.lines().map(trim_allowlist).filter(|s| !s.is_empty()).map(str::to_owned));
                }
                "--gc-sections" => explicit_gc = Some(true),
                "--no-gc-sections" => explicit_gc = Some(false),
                "--start-lib" => {
                    ensure!(start_lib.is_none(), "nested --start-lib");
                    start_lib = Some(inputs.len());
                }
                "--end-lib" => {
                    let start = start_lib.take().ok_or_else(|| missing("stray --end-lib"))?;
                    opts.lazy_inputs.extend(start..inputs.len());
                }
                "--whole-archive" => whole = true,
                "--no-whole-archive" => whole = false,
                "--strip-all" | "-s" => {
                    opts.strip_all = true;
                    opts.strip_debug = true;
                }
                "--strip-debug" | "-S" => opts.strip_debug = true,
                // As in wasm-ld, a zero size leaves the limit to the layout.
                "--initial-memory" => {
                    let bytes = integer(value()?).context("invalid initial memory")?;
                    opts.initial_memory = (bytes != 0).then_some(bytes);
                }
                "--max-memory" => {
                    let bytes = integer(value()?).context("invalid maximum memory")?;
                    opts.max_memory = (bytes != 0).then_some(bytes);
                }
                "-z" => {
                    let v = value()?;
                    if v == "muldefs" {
                        allow_muldefs = true;
                        return Ok(false);
                    }
                    if v == "stack-size" {
                        return Err(literal("invalid stack-size:"));
                    }
                    if let Some(size) = v.strip_prefix("stack-size=") {
                        opts.stack_size = auto_radix(size).context("invalid stack size")?;
                    } else {
                        unknown_z.push(v.to_owned());
                    }
                }
                "-L" => search.push(value()?.into()),
                "-l" => {
                    let n = value()?;
                    inputs.push((Named::Library(n.to_owned()), whole));
                }
                "--" => {
                    inputs.extend(args.by_ref().map(|a| (Named::Path(a.into()), whole)));
                    return Ok(false);
                }
                _ if arg.starts_with("--lto-CGO") => opts.lto_adapter.codegen_level = Some(codegen_level(&arg[9..])?),
                _ if arg.starts_with("--lto-O") => opts.lto_optimization = Some(lto_level(&arg[7..])?),
                _ if arg.starts_with("-y") => {
                    opts.trace_symbols.insert(arg[2..].to_owned());
                }
                _ if arg.starts_with("-u") => opts.undefined.push(arg[2..].to_owned()),
                _ if arg.starts_with("-L") => search.push(arg[2..].into()),
                _ if arg.starts_with("-l") => {
                    inputs.push((Named::Library(arg[2..].to_owned()), whole));
                }
                _ if arg.starts_with('-') => {
                    return Err(message(format!("unsupported WebAssembly option: {arg}")));
                }
                _ => {
                    opts.direct_inputs.push((arg.as_ptr() as usize, arg.len()));
                    inputs.push((Named::Path(arg.into()), whole));
                }
            }
            Ok(false)
        })() {
            Ok(true) => return Ok(None),
            Ok(false) => {}
            Err(error) if probe.is_some() => {
                option_error.get_or_insert(error);
            }
            Err(error) => return Err(error),
        }
    }
    input_modes.resize(inputs.len(), static_libraries);
    if let Some((probe, detected)) = probe {
        let mut paths = inputs
            .iter()
            .filter_map(|(input, _)| match input {
                Named::Path(path) => Some(path.as_path()),
                Named::Library(_) => None,
            })
            .peekable();
        *detected = if paths.peek().is_some() {
            probe(&mut paths)
        } else {
            let mut misses = Vec::new();
            let libraries: Vec<_> = inputs
                .iter()
                .zip(&input_modes)
                .filter_map(|((input, _), is_static)| {
                    let Named::Library(name) = input else { return None };
                    library(name, &search, !is_static.unwrap_or(!(shared || pie)), &mut misses).ok()
                })
                .collect();
            probe(&mut libraries.iter().map(PathBuf::as_path))
        };
        if !*detected {
            return Ok(None);
        }
        if let Some(error) = option_error {
            return Err(error);
        }
    }
    if let Some(value) = invalid_thread_jobs.filter(|_| !explicit_lto_jobs) {
        return Err(message(format!("--thinlto-jobs: invalid job count: {value}")));
    }
    if print_version {
        let version = bald_args_gnu_defaults::lld_version(false);
        if bald_wasm_options::names_stdout(&opts.output) {
            eprint!("{version}");
        } else {
            print!("{version}");
        }
        if inputs.iter().all(|(input, _)| matches!(input, Named::Library(_))) {
            return Ok(None);
        }
    }
    // As in wasm-ld, an unterminated --start-lib runs to the end.
    if let Some(start) = start_lib {
        opts.lazy_inputs.extend(start..inputs.len());
    }
    opts.gc = explicit_gc.unwrap_or(!relocatable);
    // On unless the link looks like a release build: wasm-ld's own default
    // is -O1, and rustc passes -O2 and above for release profiles; an LTO
    // level of 1 and above counts too. clang passes wasm-ld no level, so
    // otherwise its objects decide, as for ELF: on with debug information.
    let release = opts.strip_all || opts.optimize >= 2 || opts.lto_optimization.is_some_and(|level| level > 0);
    opts.incremental = explicit_incremental.unwrap_or_else(|| {
        default_incremental
            && !release
            && debug_info.is_none_or(|probe| {
                let paths: Vec<_> = (inputs.iter())
                    .filter_map(|(input, _)| match input {
                        Named::Path(path) => Some(path.as_path()),
                        Named::Library(_) => None,
                    })
                    .collect();
                probe(&paths) != Some(false)
            })
    });
    opts.merge_data_segments = explicit_merge_data_segments.unwrap_or(!relocatable);
    // wasm-ld's default entry of a shared library is its constructors.
    if !explicit_entry && relocatable {
        opts.entry = None;
    } else if !explicit_entry && shared {
        opts.entry = Some("__wasm_call_ctors".to_owned());
    }
    // As in wasm-ld, -r --shared output exports nothing by default.
    opts.export_dynamic = explicit_export_dynamic.unwrap_or(shared && !relocatable);
    if let Some(import) = named_memory_import {
        opts.import_memory = Some(import);
    }
    if let Some(name) = named_memory_export {
        opts.export_memory = Some(name);
    }
    if !explicit_memory_export && (opts.import_memory.is_some() || shared) {
        opts.export_memory = None;
    }
    ensure!(
        !(opts.lto_adapter.emit_indexes
            && !opts.lto_adapter.index_only
            && (opts.lto_adapter.prefix_replace.is_some() || opts.lto_adapter.suffix_replace.is_some())),
        "ThinLTO path replacement requires --thinlto-index-only"
    );
    ensure!(
        !(opts.lto_adapter.prefix_replace.as_ref().is_some_and(|s| s.split(';').count() == 3)
            && opts.lto_adapter.linked_objects.is_none()),
        "ThinLTO native prefix requires --thinlto-index-only=FILE"
    );
    opts.allow_multiple_definition |= allow_muldefs;
    // The legacy allow-all flag overrides the unresolved policy regardless
    // of argument order, matching wasm-ld.
    if allow_all_undefined {
        opts.allow_undefined = true;
        opts.unresolved = Unresolved::IgnoreAll;
    }
    ensure!(!(shared && pie), "--shared and --pie cannot be combined");
    // wasm-ld 18 lacks --no-growable-memory; wasm-ld 19, which added it,
    // rejects a maximum alongside it rather than choosing one.
    ensure!(
        !(opts.no_growable_memory && opts.max_memory.is_some()),
        "--max-memory is incompatible with --no-growable-memory"
    );
    ensure!(!(relocatable && pie), "-r and -pie may not be used together");
    opts.output_kind = match (relocatable, shared, pie) {
        (false, false, false) => OutputKind::Executable,
        (false, false, true) => OutputKind::Pie,
        (false, true, _) => OutputKind::Shared,
        (true, false, _) => OutputKind::Relocatable,
        (true, true, _) => OutputKind::RelocatableShared,
    };
    if opts.pic() {
        ensure!(
            opts.global_base.is_none_or(|base| base == 0) && (!explicit_table_base || opts.table_base == 0),
            "PIC output uses loader-provided memory and table bases"
        );
        // As in wasm-ld, the loader owns the table, while memory limits and
        // the initial heap still apply to the memory the module asks for.
        ensure!(!opts.export_table, "-shared/-pie is incompatible with --export-table");
        if opts.shared() {
            ensure!(opts.export_memory.is_none(), "--export-memory is incompatible with --shared");
            opts.import_memory.get_or_insert_with(|| ("env".into(), "memory".into()));
            opts.export_memory = None;
        }
        opts.import_table = true;
        opts.table_base = 0;
        opts.global_base = Some(0);
        // The dynamic loader owns stack allocation for both PIE and shared output.
        opts.stack_size = 0;
        opts.stack_first = false;
    } else {
        opts.table_base = opts.table_base.max(1);
    }
    for ((input, whole), is_static) in inputs.into_iter().zip(&input_modes) {
        let path = match input {
            Named::Path(path) => path,
            Named::Library(n) => {
                let shared = !is_static.unwrap_or(!opts.pic());
                library(&n, &search, shared, &mut opts.library_misses)?
            }
        };
        opts.inputs.push((path, whole));
    }
    // Like wasm-ld 20+, a static link mode rejects shared-library inputs.
    opts.static_inputs = input_modes
        .into_iter()
        .enumerate()
        .filter(|(_, is_static)| is_static.unwrap_or(!opts.pic()))
        .map(|(index, _)| index)
        .collect();
    ensure!(
        !opts.compress_relocations || opts.strip_debug,
        "--compress-relocations requires --strip-debug or --strip-all"
    );
    ensure!(
        opts.pic() || !(opts.import_table && opts.export_table),
        "--import-table and --export-table may not be used together"
    );
    if opts.relocatable() {
        // wasm-ld's diagnostics; it stops after the table ones.
        let table = [
            (opts.export_table, "--relocatable is incompatible with --export-table"),
            (opts.growable_table, "--relocatable is incompatible with --growable-table"),
        ];
        let others = [
            (!opts.undefined.is_empty(), "-r and --undefined may not be used together"),
            (opts.entry.is_some(), "entry point specified for relocatable output file"),
            (opts.gc, "-r and --gc-sections may not be used together"),
            (opts.compress_relocations, "-r -and --compress-relocations may not be used together"),
            (shared_memory, "-r and --shared-memory may not be used together"),
            (opts.global_base.is_some_and(|base| base != 0), "-r and --global-base may not by used together"),
        ];
        let errors = |checks: &[(bool, &str)]| {
            (checks.iter().filter(|(failed, _)| *failed).map(|(_, error)| *error)).collect::<Vec<_>>().join("\n")
        };
        let errors = Some(errors(&table)).filter(|errors| !errors.is_empty()).unwrap_or_else(|| errors(&others));
        ensure!(errors.is_empty(), "{errors}");
    }
    if cooperative_threading {
        ensure!(!shared_memory, "--cooperative-threading is incompatible with --shared-memory");
        // As in wasm-ld, the embedder reads the functions it spawns from
        // the table, so a table not imported is exported.
        if !opts.import_table && !opts.relocatable() && !opts.pic() {
            opts.export_table = true;
        }
    }
    opts.threading = if cooperative_threading {
        Threading::Cooperative
    } else if shared_memory {
        Threading::SharedMemory
    } else {
        Threading::Single
    };
    ensure!(explicit_output, "no output file specified");
    ensure!(!opts.inputs.is_empty(), "no WebAssembly input files");
    if repro && opts.reproduce.is_none() {
        let mut path = opts.output.clone().into_os_string();
        path.push(".repro.tar");
        opts.reproduce = Some(path.into());
    }
    let diagnostics = bald_args_diagnostics::Diagnostics::default();
    diagnostics.set_color(opts.color_diagnostics);
    diagnostics.set_error_limit(opts.error_limit);
    if opts.fatal_warnings {
        diagnostics.report_warnings_as_errors();
    }
    if opts.no_warnings {
        diagnostics.silence();
    }
    for value in unknown_z {
        diagnostics.warn(format_args!("unknown -z value: {value}"));
    }
    if opts.symbolic && !opts.shared() {
        diagnostics.warn(format_args!("-Bsymbolic is only meaningful when combined with -shared"));
    }
    if opts.reproduce.is_some() {
        opts.command_line = original_args.iter().map(|s| (*s).to_owned()).collect();
    }
    native.finish().map_err(anyhow::Error::msg)?;
    Ok(Some((opts, diagnostics)))
}

#[cfg(test)]
mod tests;
