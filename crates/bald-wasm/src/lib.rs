//! wasm32/wasm64 linker. Unsupported semantics fail before publishing output.
#![forbid(unsafe_code)]
mod archive;
mod binary;
mod compress;
mod dso;
mod link;
mod lto;
mod metadata;
mod object;
mod partial;
mod runtime;
mod shared;
mod types;

use anyhow::{Context, Result, bail, ensure};
use std::path::PathBuf;

#[derive(Debug)]
pub struct Options {
    pub output: PathBuf,
    pub relocatable: bool,
    pub shared: bool,
    pub pie: bool,
    pub symbolic: bool,
    pub runtime_paths: Vec<String>,
    pub lto_library: Option<PathBuf>,
    pub lto_cache: Option<PathBuf>,
    pub llvm_args: Vec<String>,
    pub memory64: Option<bool>,
    pub shared_memory: bool,
    pub initial_heap: u64,
    pub no_growable_memory: bool,
    pub strip_debug: bool,
    pub compress_relocations: bool,
    pub strip_all: bool,
    pub inputs: Vec<(PathBuf, bool)>,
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
    pub(crate) fn pic(&self) -> bool {
        self.shared || self.pie
    }
}
impl Default for Options {
    fn default() -> Self {
        Self {
            output: "a.out.wasm".into(),
            relocatable: false,
            shared: false,
            pie: false,
            symbolic: false,
            runtime_paths: vec![],
            lto_library: None,
            lto_cache: None,
            llvm_args: vec![],
            memory64: None,
            shared_memory: false,
            initial_heap: 0,
            no_growable_memory: false,
            strip_debug: false,
            compress_relocations: false,
            strip_all: false,
            inputs: vec![],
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

pub fn run(args: &[&str]) -> Result<()> {
    let mut opts = Options::default();
    let mut args = args.iter().copied();
    let mut search = Vec::<PathBuf>::new();
    let mut whole = false;
    let mut allow_all_undefined = false;
    let mut static_libraries = None;
    let mut libraries = Vec::new();
    while let Some(arg) = args.next() {
        let (key, inline) = arg
            .split_once('=')
            .map_or((arg, None), |(k, v)| (k, Some(v)));
        let mut value = || {
            inline
                .or_else(|| args.next())
                .with_context(|| format!("missing value for {key}"))
        };
        match key {
            "--wasm" | "--no-demangle" | "--demangle" | "-O0" | "-O1" | "-O2" | "-O3" => {}
            "-flavor" => ensure!(value()? == "wasm", "expected wasm linker flavor"),
            "-mllvm" => opts.llvm_args.push(value()?.to_owned()),
            "--initial-heap" => {
                opts.initial_heap = value()?.parse().context("invalid initial heap")?
            }
            "-r" | "--relocatable" => {
                opts.relocatable = true;
                opts.entry = None;
                opts.gc = false;
            }
            "--shared" | "-shared" => {
                opts.shared = true;
                opts.export_dynamic = true;
            }
            "--pie" | "-pie" => opts.pie = true,
            "--Bsymbolic" | "-Bsymbolic" => opts.symbolic = true,
            "--rpath" | "-rpath" => opts.runtime_paths.push(value()?.to_owned()),
            "--Bstatic" | "-Bstatic" | "--static" | "-static" | "--non_shared" | "-non_shared"
            | "--dn" | "-dn" => static_libraries = Some(true),
            "--Bdynamic" | "-Bdynamic" | "--call_shared" | "-call_shared" | "--dy" | "-dy" => {
                static_libraries = Some(false)
            }
            "--experimental-pic" => {}
            "--shared-memory" => opts.shared_memory = true,
            "--compress-relocations" => opts.compress_relocations = true,
            "--no-growable-memory" => opts.no_growable_memory = true,
            "--table-base" => opts.table_base = value()?.parse().context("invalid table base")?,
            "--keep-section" => ensure!(
                value()? == "target_features",
                "unsupported retained section"
            ),
            "--lto-library" => opts.lto_library = Some(value()?.into()),
            "--thinlto-cache-dir" => opts.lto_cache = Some(value()?.into()),
            "--stack-first" => opts.stack_first = true,
            "--global-base" => {
                opts.global_base = Some(value()?.parse().context("invalid global base")?)
            }
            "--help" | "-h" => {
                println!(
                    "bald --wasm [options] objects...\nwasm32/wasm64 linker\n  --shared  --pie  -Bsymbolic\n  --rpath=PATH  -Bstatic  -Bdynamic\n  -r, --relocatable\n  -m wasm32|wasm64\n  -o FILE  --no-entry  --entry=NAME  --export=NAME  --export-all\n  --export-if-defined=NAME  --export-dynamic  -u NAME\n  --warn-unresolved-symbols  --error-unresolved-symbols\n  --fatal-warnings  --no-fatal-warnings  --no-warnings\n  --allow-undefined  --import-undefined  --allow-undefined-file=FILE\n  --unresolved-symbols=report-all|ignore-all|import-dynamic\n  --[no-]gc-sections  -L DIR  -l NAME\n  --whole-archive  --no-whole-archive  -z stack-size=BYTES\n  --stack-first  --global-base=BYTES  --initial-heap=BYTES\n  --shared-memory\n  --initial-memory=BYTES  --max-memory=BYTES  --no-growable-memory\n  --import-memory[=MODULE,NAME]  --export-memory[=NAME]\n  --import-table  --export-table  --growable-table  --table-base=N\n  --threads=N  --no-threads\n  --lto-library=PATH  --thinlto-cache-dir=DIR  -mllvm OPTION\n  --strip-debug  --strip-all  --compress-relocations\nShared-library inputs require --shared or --pie; shared-memory PIC and dynamic TLS are unsupported."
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
            "--export-dynamic" => opts.export_dynamic = true,
            "--no-export-dynamic" => opts.export_dynamic = false,
            "--fatal-warnings" => opts.fatal_warnings = true,
            "--no-fatal-warnings" => opts.fatal_warnings = false,
            "--warn-unresolved-symbols" => opts.warn_unresolved = true,
            "--error-unresolved-symbols" => opts.warn_unresolved = false,
            "--no-warnings" | "-w" => opts.no_warnings = true,
            "--export" => opts.exports.push(value()?.to_owned()),
            "--export-if-defined" => opts.export_if_defined.push(value()?.to_owned()),
            "--import-memory" => {
                let (module, name) = inline
                    .map(|v| v.split_once(',').unwrap_or(("env", v)))
                    .unwrap_or(("env", "memory"));
                opts.import_memory = Some((module.into(), name.into()));
                opts.export_memory = None;
            }
            "--export-memory" => opts.export_memory = Some(inline.unwrap_or("memory").into()),
            "--no-export-memory" => opts.export_memory = None,
            "--import-table" => opts.import_table = true,
            "--export-table" => opts.export_table = true,
            "--growable-table" => opts.growable_table = true,
            "--entry" | "-e" => opts.entry = Some(value()?.to_owned()),
            "--threads" => {
                let n: usize = value()?.parse().context("invalid thread count")?;
                ensure!(n != 0, "thread count must be positive");
                opts.threads = Some(n);
            }
            "--no-threads" => opts.threads = Some(1),
            "--no-entry" => opts.entry = None,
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
                let text =
                    std::fs::read_to_string(path).with_context(|| format!("reading {path}"))?;
                opts.allowed_undefined.extend(
                    text.lines()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                );
            }
            "--gc-sections" => opts.gc = true,
            "--no-gc-sections" => opts.gc = false,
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
                opts.stack_size = v
                    .strip_prefix("stack-size=")
                    .context("only -z stack-size=BYTES is supported")?
                    .parse()
                    .context("invalid stack size")?;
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
            !opts.relocatable && !opts.shared_memory,
            "PIC output does not support partial links or shared-memory TLS"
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
                !opts.stack_first
                    && opts.initial_memory.is_none()
                    && opts.max_memory.is_none()
                    && opts.initial_heap == 0
                    && opts.stack_size == 65536
                    && !opts.export_table
                    && !opts.no_growable_memory
                    && !opts.growable_table,
                "shared output does not support final memory/table layout options"
            );
            opts.entry = None;
            opts.import_memory = Some(("env".into(), "memory".into()));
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
                && opts.initial_memory.is_none()
                && opts.max_memory.is_none()
                && opts.global_base.is_none()
                && !opts.stack_first
                && !opts.import_table
                && !opts.export_table
                && opts.import_memory.is_none()
                && opts.entry.is_none()
                && opts.initial_heap == 0
                && opts.stack_size == 65536
                && !opts.no_growable_memory
                && !opts.growable_table
                && opts.table_base == 1),
        "relocatable output does not support GC, compression or final memory/table layout options"
    );
    ensure!(!opts.inputs.is_empty(), "no WebAssembly input files");
    let diagnostics = bald_args_diagnostics::Diagnostics::default();
    if opts.no_warnings {
        diagnostics.silence();
    }
    let bytes = link::link(&opts, &diagnostics)?;
    ensure!(
        !opts.fatal_warnings || diagnostics.warnings() == 0,
        "link failed because --fatal-warnings is enabled ({} warnings)",
        diagnostics.warnings()
    );
    // Validation catches malformed instruction streams as well as linker mistakes.
    // Keep this enabled until the backend's object validation is comprehensive.
    if opts.relocatable {
        object::Object::parse("<relocatable output>".into(), &bytes)
            .context("validating relocatable output metadata")?;
    }
    wasmparser::Validator::new_with_features(
        wasmparser::WasmFeatures::default() | wasmparser::WasmFeatures::LEGACY_EXCEPTIONS,
    )
    .validate_all(&bytes)
    .context("linked WebAssembly module failed validation")?;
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
