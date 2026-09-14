//! wasm32/wasm64 linker. Unsupported semantics fail before publishing output.
#![forbid(unsafe_code)]
mod archive;
mod binary;
mod build_id;
mod compress;
mod debug_names;
mod definitions;
mod dso;
mod dwarf;
mod elements;
mod emit;
mod features;
mod function_names;
mod link;
mod lto;
mod metadata;
mod names;
mod data_order;
mod object;
mod output;
mod partial;
mod reports;
mod reachable;
mod runtime;
mod segments;
mod shared;
mod strings;
mod tables;
mod types;
mod validate;
mod values;
mod variants;
mod wrap;

/// Parser entry points used by the separate cargo-fuzz workspace.
#[cfg(feature = "fuzzing")]
pub fn fuzz_input(bytes: &[u8]) {
    if let Ok(object) = object::Object::parse("fuzz.o".into(), bytes) {
        for (index, symbol) in object.symbols.iter().enumerate() {
            let _ = object.is_called_directly(index);
            let _ = object.discarded(symbol);
        }
        for reference in object.global_refs.iter().flatten() {
            let _ = object.initializer_symbol(reference);
        }
    }
    let _ = archive::Lazy::new("fuzz.o", bytes);
    let _ = dso::Library::parse(std::path::Path::new("fuzz.so"), bytes);
}

use anyhow::{Context, Result, bail, ensure};
use std::path::PathBuf;

#[derive(Clone, Debug)]
pub struct Options {
    pub output: PathBuf,
    pub reproduce: Option<PathBuf>,
    pub command_line: Vec<String>,
    pub aux_files: Vec<PathBuf>,
    pub verbose: bool,
    pub trace: bool,
    pub time: bool,
    pub time_trace: Option<PathBuf>,
    pub map: Option<PathBuf>,
    pub print_map: bool,
    pub trace_symbols: std::collections::HashSet<String>,
    pub why_extract: Option<PathBuf>,
    pub print_gc: bool,
    pub build_id: Option<build_id::BuildId>,
    pub relocatable: bool,
    pub emit_relocs: bool,
    pub shared: bool,
    pub pie: bool,
    pub symbolic: bool,
    pub wrap: std::collections::BTreeSet<String>,
    pub check_features: bool,
    pub features: Option<std::collections::BTreeSet<String>>,
    pub extra_features: std::collections::BTreeSet<String>,
    pub merge_data_segments: bool,
    pub optimize: u8,
    pub allow_multiple_definition: bool,
    pub no_inhibit_exec: bool,
    pub keep_sections: std::collections::HashSet<String>,
    pub soname: Option<String>,
    pub demangle: bool,
    pub runtime_paths: Vec<String>,
    pub lto_library: Option<PathBuf>,
    pub lto_backend: Option<PathBuf>,
    pub lto_worker: bald_llvm_lto::worker::Options,
    pub lto_optimization: Option<u8>,
    pub lto_threads: Option<usize>,
    pub lto_object: Option<PathBuf>,
    pub lto_cache: Option<PathBuf>,
    pub llvm_args: Vec<String>,
    pub memory64: Option<bool>,
    pub shared_memory: bool,
    pub initial_heap: u64,
    pub page_size: u64,
    pub no_growable_memory: bool,
    pub strip_debug: bool,
    pub compress_relocations: bool,
    pub strip_all: bool,
    pub inputs: Vec<(PathBuf, bool)>,
    pub lazy_inputs: std::collections::HashSet<usize>,
    pub exports: Vec<String>,
    pub undefined: Vec<String>,
    pub export_dynamic: bool,
    pub export_all: bool,
    pub export_if_defined: Vec<String>,
    pub import_memory: Option<(String, String)>,
    pub export_memory: Option<String>,
    pub export_table: bool,
    pub import_table: bool,
    pub table_base: u64,
    pub growable_table: bool,
    pub entry: Option<String>,
    pub allow_undefined: bool,
    pub ignore_undefined: bool,
    pub warn_unresolved: bool,
    pub error_limit: usize,
    pub color_diagnostics: bool,
    pub check_shared_signatures: bool,
    pub fatal_warnings: bool,
    pub no_warnings: bool,
    pub import_dynamic: bool,
    pub allowed_undefined: std::collections::HashSet<String>,
    pub gc: bool,
    pub stack_size: u64,
    pub stack_first: bool,
    pub global_base: Option<u64>,
    pub threads: Option<usize>,
    pub initial_memory: Option<u64>,
    pub max_memory: Option<u64>,
}
impl Options {
    pub(crate) fn keep_custom(&self, name: &str) -> bool {
        !matches!(name, ".llvmbc" | ".llvmcmd")
            && !((self.strip_all || self.strip_debug) && name.starts_with(".debug_"))
    }
    pub(crate) fn keep_metadata(&self, name: &str) -> bool {
        !self.strip_all || self.keep_sections.contains(name)
    }
    pub(crate) fn pic(&self) -> bool {
        self.shared || self.pie
    }
}
impl Default for Options {
    fn default() -> Self {
        Self {
            output: "a.out.wasm".into(),
            reproduce: None,
            command_line: vec![],
            aux_files: vec![],
            verbose: false,
            trace: false,
            time: false,
            time_trace: None,
            map: None,
            print_map: false,
            trace_symbols: Default::default(),
            why_extract: None,
            print_gc: false,
            build_id: None,
            relocatable: false,
            emit_relocs: false,
            shared: false,
            pie: false,
            symbolic: false,
            wrap: Default::default(),
            check_features: true,
            features: None,
            extra_features: Default::default(),
            merge_data_segments: true,
            optimize: 1,
            allow_multiple_definition: false,
            no_inhibit_exec: false,
            keep_sections: Default::default(),
            soname: None,
            demangle: true,
            runtime_paths: vec![],
            lto_library: None,
            lto_backend: None,
            lto_worker: Default::default(),
            lto_optimization: None,
            lto_threads: None,
            lto_object: None,
            lto_cache: None,
            llvm_args: vec![],
            memory64: None,
            shared_memory: false,
            initial_heap: 0,
            page_size: 65536,
            no_growable_memory: false,
            strip_debug: false,
            compress_relocations: false,
            strip_all: false,
            inputs: vec![],
            lazy_inputs: Default::default(),
            exports: vec![],
            undefined: vec![],
            export_dynamic: false,
            export_all: false,
            export_if_defined: vec![],
            import_memory: None,
            export_memory: Some("memory".into()),
            export_table: false,
            import_table: false,
            table_base: 1,
            growable_table: false,
            entry: Some("_start".into()),
            allow_undefined: false,
            ignore_undefined: false,
            warn_unresolved: false,
            error_limit: 20,
            color_diagnostics: false,
            check_shared_signatures: true,
            fatal_warnings: false,
            no_warnings: false,
            import_dynamic: false,
            allowed_undefined: Default::default(),
            gc: true,
            stack_size: 65536,
            stack_first: false,
            global_base: None,
            threads: None,
            initial_memory: None,
            max_memory: None,
        }
    }
}

// GNU-style spellings accepted by lld/wasm/Options.td. Keep this allowlist
// explicit: Wasm-only options such as --import-memory require two dashes.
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
        "-V" => "--version",
        "--library" | "-library" => "-l",
        "--library-path" | "-library-path" => "-L",
        _ => GNU
            .iter()
            .copied()
            .find(|name| &name[1..] == key)
            .unwrap_or(key),
    }
}

pub fn run(args: &[&str]) -> Result<()> {
    run_with_lifetime(args, false)
}

/// Link once in a command-line process that will exit after this call.
/// Completed LLVM graphs and caller-participating worker pools may be reclaimed
/// by process exit. Reusable hosts
/// should call `run`, which retains normal per-call cleanup.
pub fn run_one_shot(args: &[&str]) -> Result<()> {
    run_with_lifetime(args, true)
}

fn run_with_lifetime(args: &[&str], process_lifetime: bool) -> Result<()> {
    use std::io::IsTerminal;
    let color = args
        .iter()
        .take_while(|arg| **arg != "--")
        .fold(false, |color, arg| match *arg {
            "--color-diagnostics" | "--color-diagnostics=always" => true,
            "-color-diagnostics" | "-color-diagnostics=always" => true,
            "--no-color-diagnostics" | "--color-diagnostics=never" => false,
            "-no-color-diagnostics" | "-color-diagnostics=never" => false,
            "--color-diagnostics=auto" => std::io::stderr().is_terminal(),
            "-color-diagnostics=auto" => std::io::stderr().is_terminal(),
            _ => color,
        });
    run_impl(args, process_lifetime).map_err(|error| {
        if color {
            anyhow::anyhow!("\x1b[1;31merror:\x1b[0m {error:#}")
        } else {
            error
        }
    })
}

fn run_impl(args: &[&str], process_lifetime: bool) -> Result<()> {
    let mut opts = Options::default();
    opts.lto_worker.process_lifetime = process_lifetime;
    let original_args = args;
    let mut args = args.iter().copied();
    let mut search = Vec::<PathBuf>::new();
    let mut whole = false;
    let mut start_lib = None;
    let mut allow_all_undefined = false;
    let mut allow_muldefs = false;
    let mut static_libraries = None;
    let mut explicit_gc = None;
    let mut explicit_merge_data_segments = None;
    let mut explicit_entry = false;
    let mut explicit_export_dynamic = None;
    let mut named_memory_import = None;
    let mut named_memory_export = None;
    let mut explicit_memory_export = false;
    let mut unknown_z = Vec::new();
    let mut libraries = Vec::new();
    while let Some(arg) = args.next() {
        let (key, inline) = arg
            .split_once('=')
            .map_or((arg, None), |(k, v)| (k, Some(v)));
        let key = option_key(key);
        let (key, inline) = ["-o", "-O", "-e", "-z", "-m", "-L", "-l", "-u", "-y"]
            .into_iter()
            .find(|prefix| key.starts_with(prefix) && key.len() > prefix.len())
            .map_or((key, inline), |prefix| (prefix, Some(&arg[prefix.len()..])));
        let mut value = || {
            inline
                .or_else(|| args.next())
                .with_context(|| format!("missing value for {key}"))
        };
        match key {
            "--reproduce" => opts.reproduce = Some(value()?.into()),
            "--verbose" => opts.verbose = true,
            "--rsp-quoting" => ensure!(
                matches!(value()?, "posix" | "windows"),
                "invalid response-file quoting"
            ),
            "--Map" | "-Map" => {
                opts.map = Some(value()?.into());
                opts.print_map = false;
            }
            "--print-map" | "-M" => {
                opts.print_map = true;
                opts.map = None;
            }
            "--wrap" | "-wrap" => {
                opts.wrap.insert(value()?.to_owned());
            }
            "--trace" | "-t" => opts.trace = true,
            "--time" => opts.time = true,
            "--time-trace" => {
                opts.time_trace = Some(inline.map_or_else(PathBuf::new, PathBuf::from))
            }
            "--trace-symbol" | "-y" => {
                opts.trace_symbols.insert(value()?.to_owned());
            }
            "--why-extract" => opts.why_extract = Some(value()?.into()),
            "--print-gc-sections" => opts.print_gc = true,
            "--no-print-gc-sections" => opts.print_gc = false,
            "--build-id" => opts.build_id = build_id::BuildId::parse(inline.unwrap_or("fast"))?,
            "--wasm" => {}
            "-O" => {
                opts.optimize = value()?
                    .parse::<u32>()
                    .context("invalid optimization level")?
                    .min(255) as u8
            }
            "-flavor" => ensure!(value()? == "wasm", "expected wasm linker flavor"),
            "-mllvm" | "--mllvm" => opts.llvm_args.push(value()?.to_owned()),
            "--page-size" => {
                opts.page_size = value()?.parse().context("invalid memory page size")?;
                ensure!(
                    matches!(opts.page_size, 1 | 65536),
                    "memory page size must be 1 or 65536"
                );
            }
            "--initial-heap" => {
                opts.initial_heap = value()?.parse().context("invalid initial heap")?
            }
            "-r" | "--relocatable" => {
                opts.relocatable = true;
            }
            "--shared" | "-shared" => {
                opts.shared = true;
            }
            "--pie" | "-pie" => opts.pie = true,
            "--no-pie" => opts.pie = false,
            "--Bsymbolic" | "-Bsymbolic" => opts.symbolic = true,
            "--soname" | "-soname" => opts.soname = Some(value()?.to_owned()),
            "--demangle" => opts.demangle = true,
            "--no-demangle" => opts.demangle = false,
            "--rpath" | "-rpath" => opts.runtime_paths.push(value()?.to_owned()),
            "--Bstatic" | "-Bstatic" | "--static" | "-static" | "--non_shared" | "-non_shared"
            | "--dn" | "-dn" => static_libraries = Some(true),
            "--Bdynamic" | "-Bdynamic" | "--call_shared" | "-call_shared" | "--dy" | "-dy" => {
                static_libraries = Some(false)
            }
            "--experimental-pic" => {}
            "--check-features" => opts.check_features = true,
            "--no-check-features" => opts.check_features = false,
            "--features" => {
                opts.features = Some(
                    value()?
                        .split(',')
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect(),
                )
            }
            "--extra-features" => {
                opts.extra_features = value()?
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            }
            "--merge-data-segments" => explicit_merge_data_segments = Some(true),
            "--no-merge-data-segments" => explicit_merge_data_segments = Some(false),
            "--shared-memory" => opts.shared_memory = true,
            "--compress-relocations" => opts.compress_relocations = true,
            "--no-growable-memory" => opts.no_growable_memory = true,
            "--table-base" => opts.table_base = value()?.parse().context("invalid table base")?,
            "--keep-section" => {
                opts.keep_sections.insert(value()?.to_owned());
            }
            "--emit-relocs" => opts.emit_relocs = true,
            "--noinhibit-exec" => opts.no_inhibit_exec = true,
            "--allow-multiple-definition" => opts.allow_multiple_definition = true,
            "--no-allow-multiple-definition" => opts.allow_multiple_definition = false,
            "--lto-O" => {
                let level = value()?
                    .parse::<u8>()
                    .context("invalid LTO optimization level")?;
                ensure!(level <= 3, "LTO optimization level must be 0 through 3");
                opts.lto_optimization = Some(level);
            }
            "--lto-worker" => opts.lto_worker.executable = Some(value()?.into()),
            "--lto-CGO" => {
                let n = value()?.parse()?;
                ensure!(n <= 3, "LTO code-generation level must be 0 through 3");
                opts.lto_worker.codegen_level = Some(n);
            }
            "--lto-partitions" => {
                let n = value()?.parse()?;
                ensure!(n > 0, "LTO partitions must be positive");
                opts.lto_worker.partitions = Some(n);
            }
            "--save-temps" => opts.lto_worker.save_temps = true,
            "--thinlto-cache-policy" => opts.lto_worker.cache_policy = Some(value()?.into()),
            "--thinlto-emit-index-files" => opts.lto_worker.emit_indexes = true,
            "--thinlto-emit-imports-files" => opts.lto_worker.emit_imports = true,
            "--thinlto-index-only" => {
                opts.lto_worker.index_only = true;
                opts.lto_worker.linked_objects = inline.map(Into::into);
            }
            "--thinlto-prefix-replace" => {
                let s = value()?;
                ensure!(
                    (2..=3).contains(&s.split(';').count()),
                    "ThinLTO prefix replacement requires OLD;NEW[;NATIVE]"
                );
                opts.lto_worker.prefix_replace = Some(s.into());
            }
            "--thinlto-object-suffix-replace" => {
                let s = value()?;
                ensure!(
                    s.split(';').count() == 2,
                    "ThinLTO suffix replacement requires OLD;NEW"
                );
                opts.lto_worker.suffix_replace = Some(s.into());
            }
            "--lto-debug-pass-manager" => opts.lto_worker.debug_pass_manager = true,
            "--disable-verify" => opts.llvm_args.push("-disable-llvm-verifier".into()),
            "--lto-obj-path" => opts.lto_object = Some(value()?.into()),
            "--thinlto-jobs" => {
                let jobs = value()?;
                opts.lto_threads = Some(if jobs == "all" {
                    std::thread::available_parallelism()?.get()
                } else {
                    let n = jobs.parse().context("invalid ThinLTO job count")?;
                    ensure!(n > 0, "ThinLTO job count must be positive");
                    n
                });
            }
            "--lto-library" => opts.lto_library = Some(value()?.into()),
            "--lto-backend" => opts.lto_backend = Some(value()?.into()),
            "--thinlto-cache-dir" => opts.lto_cache = Some(value()?.into()),
            "--stack-first" => opts.stack_first = true,
            "--no-stack-first" => opts.stack_first = false,
            "--global-base" => {
                opts.global_base = Some(value()?.parse().context("invalid global base")?)
            }
            "--help" | "-h" => {
                println!(
                    "bald --wasm [options] objects...\nwasm32/wasm64 linker\n  --shared  --pie  -Bsymbolic\n  --rpath=PATH  -Bstatic  -Bdynamic\n  -r, --relocatable\n  -m wasm32|wasm64\n  -o FILE  --no-entry  --entry=NAME  --export=NAME  --export-all\n  --export-if-defined=NAME  --export-dynamic  -u NAME\n  --warn-unresolved-symbols  --error-unresolved-symbols\n  --fatal-warnings  --no-fatal-warnings  --no-warnings\n  --allow-undefined  --import-undefined  --allow-undefined-file=FILE\n  --unresolved-symbols=report-all|ignore-all|import-dynamic\n  --[no-]gc-sections  -L DIR  -l NAME\n  --whole-archive  --no-whole-archive  -z stack-size=BYTES\n  --[no-]stack-first  --global-base=BYTES  --initial-heap=BYTES\n  --shared-memory\n  --initial-memory=BYTES  --max-memory=BYTES  --no-growable-memory\n  --import-memory[=MODULE,NAME]  --export-memory[=NAME]\n  --import-table  --export-table  --growable-table  --table-base=N\n  --threads=N  --no-threads\n  --lto-backend=DIR  --lto-library=PATH  --thinlto-cache-dir=DIR  -mllvm OPTION\n  --strip-debug  --strip-all  --compress-relocations\n  --start-lib  --end-lib  --[no-]allow-multiple-definition\n  --soname=NAME  --[no-]demangle  --keep-section=NAME\n  --[no-]merge-data-segments  --page-size=1|65536\n  --build-id[=fast|sha1|uuid|0xHEX|none]\n  --features=LIST  --extra-features=LIST  --[no-]check-features\n  --lto-O0..3  --thinlto-jobs=N  --lto-obj-path=PATH  --disable-verify\n  --wrap=NAME  --emit-relocs  --Map=FILE  --print-map\n  --time  --time-trace[=FILE]\n  --trace  --trace-symbol=NAME  --why-extract=FILE  --print-gc-sections\n  --error-limit=N  --color-diagnostics=auto|always|never\n  --noinhibit-exec  --no-shlib-sigcheck  --reproduce=FILE\n  --rsp-quoting=posix|windows  --verbose\n  --lto-worker=PATH  --lto-CGO0..3  --lto-partitions=N  --save-temps\n  --thinlto-cache-policy=POLICY  --thinlto-emit-index-files\n  --thinlto-emit-imports-files  --thinlto-index-only[=FILE]\n  --thinlto-prefix-replace=OLD;NEW[;NATIVE]\n  --thinlto-object-suffix-replace=OLD;NEW  --lto-debug-pass-manager\nShared-library inputs require --shared or --pie; dynamic TLS requires --shared-memory."
                );
                return Ok(());
            }
            "--version" | "-v" => {
                println!("bald-wasm {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "-m" => {
                opts.memory64 = Some(match value()? {
                    "wasm32" => false,
                    "wasm64" => true,
                    _ => bail!("unsupported WebAssembly emulation"),
                })
            }
            "-mwasm32" => opts.memory64 = Some(false),
            "-mwasm64" => opts.memory64 = Some(true),
            "-o" | "--output" => opts.output = value()?.into(),
            "--undefined" | "-u" => opts.undefined.push(value()?.to_owned()),
            "--export-dynamic" => explicit_export_dynamic = Some(true),
            "--no-export-dynamic" => explicit_export_dynamic = Some(false),
            "--fatal-warnings" => opts.fatal_warnings = true,
            "--no-fatal-warnings" => opts.fatal_warnings = false,
            "--no-shlib-sigcheck" => opts.check_shared_signatures = false,
            "--error-limit" => {
                opts.error_limit = value()?.parse().context("invalid error limit")?
            }
            "--color-diagnostics" => {
                use std::io::IsTerminal;
                opts.color_diagnostics = match inline.unwrap_or("always") {
                    "always" => true,
                    "never" => false,
                    "auto" => std::io::stderr().is_terminal(),
                    _ => bail!("invalid diagnostics color mode"),
                };
            }
            "--no-color-diagnostics" => opts.color_diagnostics = false,
            "--warn-unresolved-symbols" => opts.warn_unresolved = true,
            "--error-unresolved-symbols" => opts.warn_unresolved = false,
            "--no-warnings" | "-w" => opts.no_warnings = true,
            "--export" => opts.exports.push(value()?.to_owned()),
            "--export-if-defined" => opts.export_if_defined.push(value()?.to_owned()),
            "--import-memory" => {
                opts.import_memory = Some(("env".into(), "memory".into()));
                if let Some(v) = inline {
                    let (module, name) = v.split_once(',').unwrap_or((v, ""));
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
            "--no-export-memory" => {
                explicit_memory_export = true;
                named_memory_export = None;
                opts.export_memory = None;
            }
            "--import-table" => opts.import_table = true,
            "--export-table" => opts.export_table = true,
            "--growable-table" => opts.growable_table = true,
            "--entry" | "-e" => {
                explicit_entry = true;
                opts.entry = Some(value()?.to_owned());
            }
            "--threads" => {
                let n: usize = value()?.parse().context("invalid thread count")?;
                ensure!(n != 0, "thread count must be positive");
                opts.threads = Some(n);
            }
            "--no-threads" => opts.threads = Some(1),
            "--no-entry" => {
                explicit_entry = true;
                opts.entry = None;
            }
            "--export-all" => opts.export_all = true,
            "--allow-undefined" => {
                allow_all_undefined = true;
                opts.allow_undefined = true;
                opts.ignore_undefined = true;
                opts.import_dynamic = false;
            }
            "--import-undefined" => opts.allow_undefined = true,
            "--unresolved-symbols" => match value()? {
                "report-all" => {
                    opts.ignore_undefined = false;
                    opts.import_dynamic = false;
                }
                "ignore-all" => {
                    opts.ignore_undefined = true;
                    opts.import_dynamic = false;
                }
                "import-dynamic" => {
                    opts.ignore_undefined = false;
                    opts.import_dynamic = true;
                }
                v => bail!("unsupported unresolved-symbol policy: {v}"),
            },
            "--allow-undefined-file" => {
                let path = value()?;
                opts.aux_files.push(path.into());
                let text =
                    std::fs::read_to_string(path).with_context(|| format!("reading {path}"))?;
                opts.allowed_undefined.extend(
                    text.lines()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                );
            }
            "--gc-sections" => explicit_gc = Some(true),
            "--no-gc-sections" => explicit_gc = Some(false),
            "--start-lib" => {
                ensure!(start_lib.is_none(), "nested --start-lib");
                start_lib = Some(opts.inputs.len());
            }
            "--end-lib" => {
                let start = start_lib.take().context("--end-lib without --start-lib")?;
                opts.lazy_inputs.extend(start..opts.inputs.len());
            }
            "--whole-archive" => whole = true,
            "--no-whole-archive" => whole = false,
            "--strip-all" | "-s" => {
                opts.strip_all = true;
                opts.strip_debug = true;
            }
            "--strip-debug" | "-S" => opts.strip_debug = true,
            "--initial-memory" => {
                opts.initial_memory = Some(value()?.parse().context("invalid initial memory")?)
            }
            "--max-memory" => {
                opts.max_memory = Some(value()?.parse().context("invalid maximum memory")?)
            }
            "-z" => {
                let v = value()?;
                if v == "muldefs" {
                    allow_muldefs = true;
                    continue;
                }
                if let Some(size) = v.strip_prefix("stack-size=") {
                    opts.stack_size = size.parse().context("invalid stack size")?;
                } else {
                    unknown_z.push(v.to_owned());
                }
            }
            "-L" => search.push(value()?.into()),
            "-l" => {
                let n = value()?;
                libraries.push((opts.inputs.len(), n.to_owned(), static_libraries));
                opts.inputs.push((Default::default(), whole));
            }
            "--" => {
                opts.inputs.extend(args.map(|a| (a.into(), whole)));
                break;
            }
            _ if arg.starts_with("--lto-CGO") => {
                let n = arg[9..].parse()?;
                ensure!(n <= 3, "LTO code-generation level must be 0 through 3");
                opts.lto_worker.codegen_level = Some(n);
            }
            _ if arg.starts_with("--lto-O") => {
                let level = arg[7..]
                    .parse::<u8>()
                    .context("invalid LTO optimization level")?;
                ensure!(level <= 3, "LTO optimization level must be 0 through 3");
                opts.lto_optimization = Some(level);
            }
            _ if arg.starts_with("-y") => {
                opts.trace_symbols.insert(arg[2..].to_owned());
            }
            _ if arg.starts_with("-u") => opts.undefined.push(arg[2..].to_owned()),
            _ if arg.starts_with("-L") => search.push(arg[2..].into()),
            _ if arg.starts_with("-l") => {
                libraries.push((opts.inputs.len(), arg[2..].to_owned(), static_libraries));
                opts.inputs.push((Default::default(), whole));
            }
            _ if arg.starts_with('-') => bail!("unsupported WebAssembly option: {arg}"),
            _ => opts.inputs.push((arg.into(), whole)),
        }
    }
    ensure!(start_lib.is_none(), "missing --end-lib");
    opts.gc = explicit_gc.unwrap_or(!opts.relocatable);
    opts.merge_data_segments = explicit_merge_data_segments.unwrap_or(!opts.relocatable);
    if !explicit_entry && (opts.relocatable || opts.shared) {
        opts.entry = None;
    }
    opts.export_dynamic = explicit_export_dynamic.unwrap_or(opts.shared);
    if let Some(import) = named_memory_import {
        opts.import_memory = Some(import);
    }
    if let Some(name) = named_memory_export {
        opts.export_memory = Some(name);
    }
    if !explicit_memory_export && (opts.import_memory.is_some() || opts.shared) {
        opts.export_memory = None;
    }
    ensure!(
        !(opts.lto_worker.emit_indexes
            && !opts.lto_worker.index_only
            && (opts.lto_worker.prefix_replace.is_some()
                || opts.lto_worker.suffix_replace.is_some())),
        "ThinLTO path replacement requires --thinlto-index-only"
    );
    ensure!(
        !(opts
            .lto_worker
            .prefix_replace
            .as_ref()
            .is_some_and(|s| s.split(';').count() == 3)
            && opts.lto_worker.linked_objects.is_none()),
        "ThinLTO native prefix requires --thinlto-index-only=FILE"
    );
    opts.allow_multiple_definition |= allow_muldefs;
    // The legacy allow-all flag overrides the unresolved policy regardless
    // of argument order, matching wasm-ld.
    if allow_all_undefined {
        opts.allow_undefined = true;
        opts.ignore_undefined = true;
        opts.import_dynamic = false;
    }
    ensure!(
        !(opts.shared && opts.pie),
        "--shared and --pie cannot be combined"
    );
    if opts.pic() {
        ensure!(
            !opts.relocatable,
            "PIC output does not support partial links"
        );
        ensure!(
            opts.global_base.is_none_or(|base| base == 0) && opts.table_base == 1,
            "PIC output uses loader-provided memory and table bases"
        );
        ensure!(
            opts.stack_size.is_multiple_of(16),
            "stack size must be a multiple of 16"
        );
        if opts.shared {
            ensure!(
                opts.export_memory.is_none(),
                "--export-memory is incompatible with --shared"
            );
            ensure!(
                !opts.stack_first
                    && opts.initial_memory.is_none()
                    && (opts.shared_memory || opts.max_memory.is_none())
                    && opts.initial_heap == 0
                    && opts.stack_size == 65536
                    && !opts.export_table
                    && !opts.no_growable_memory
                    && !opts.growable_table,
                "shared output does not support final memory/table layout options"
            );
            opts.import_memory
                .get_or_insert_with(|| ("env".into(), "memory".into()));
            opts.export_memory = None;
        }
        opts.import_dynamic = true;
        opts.import_table = true;
        opts.table_base = 0;
        opts.global_base = Some(0);
        // The dynamic loader owns stack allocation for both PIE and shared output.
        opts.stack_size = 0;
        opts.stack_first = false;
    } else {
        opts.table_base = opts.table_base.max(1);
    }
    for (index, n, is_static) in libraries {
        opts.inputs[index].0 = library(&n, &search, !is_static.unwrap_or(!opts.pic()))?;
    }
    ensure!(
        !opts.compress_relocations || opts.strip_debug,
        "--compress-relocations requires --strip-debug or --strip-all"
    );
    ensure!(
        opts.pic() || !(opts.import_table && opts.export_table),
        "--import-table and --export-table may not be used together"
    );
    ensure!(
        !opts.relocatable
            || (!opts.gc
                && !opts.compress_relocations
                && !opts.shared_memory
                && !opts.import_dynamic
                && opts.global_base.is_none_or(|base| base == 0)
                && !opts.export_table
                && opts.entry.is_none()
                && !opts.growable_table),
        "relocatable output does not support GC, compression or final memory/table layout options"
    );
    ensure!(!opts.inputs.is_empty(), "no WebAssembly input files");
    let diagnostics = bald_args_diagnostics::Diagnostics::default();
    diagnostics.set_color(opts.color_diagnostics);
    diagnostics.set_error_limit(opts.error_limit);
    if opts.no_warnings {
        diagnostics.silence();
    }
    for value in unknown_z {
        diagnostics.warn(format_args!("unknown -z value: {value}"));
    }
    if opts.reproduce.is_some() {
        opts.command_line = original_args.iter().map(|s| (*s).to_owned()).collect();
    }
    let link::Linked {
        mut bytes,
        validation,
        staged,
        prepared,
    } = link::link(&opts, &diagnostics)?;
    if opts.lto_worker.index_only {
        return Ok(());
    }
    if let Some(build_id) = &opts.build_id {
        build_id.append(&mut bytes)?;
    }
    ensure!(
        !opts.fatal_warnings || diagnostics.warnings() == 0,
        "link failed because --fatal-warnings is enabled ({} warnings)",
        diagnostics.warnings()
    );
    if let Some(staged) = staged {
        debug_assert!(opts.build_id.is_none() && validation.is_none() && !opts.relocatable);
        return staged.finish(&bytes, opts.threads, &opts.output);
    }
    // Validation catches malformed instruction streams as well as linker mistakes.
    // Keep this enabled until the backend's object validation is comprehensive.
    if opts.relocatable {
        object::Object::parse("<relocatable output>".into(), &bytes)
            .context("validating relocatable output metadata")?;
    }
    let validated = if let Some((core_end, validation)) = validation {
        // The core remains immutable: metadata and build IDs only append custom
        // sections. Complete validation without rescanning the checked prefix.
        validate::after_core(&bytes, core_end, validation)
    } else {
        validate::validate(&bytes, opts.threads)
    };
    validated.context("linked WebAssembly module failed validation")?;
    if let Some(prepared) = prepared {
        return prepared?.finish(&bytes, &opts.output);
    }
    // Atomic publication also preserves an existing output on any earlier failure.
    let parent = opts
        .output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent).context("creating WebAssembly output")?;
    std::io::Write::write_all(&mut tmp, &bytes)?;
    tmp.persist(&opts.output)
        .with_context(|| format!("writing {}", opts.output.display()))?;
    Ok(())
}
fn library(name: &str, search: &[PathBuf], shared: bool) -> Result<PathBuf> {
    let filenames = if let Some(exact) = name.strip_prefix(':') {
        vec![exact.to_owned()]
    } else if shared {
        vec![format!("lib{name}.so"), format!("lib{name}.a")]
    } else {
        vec![format!("lib{name}.a")]
    };
    search
        .iter()
        .flat_map(|dir| filenames.iter().map(move |name| dir.join(name)))
        .find(|p| p.is_file())
        .with_context(|| format!("cannot find library {name}"))
}
