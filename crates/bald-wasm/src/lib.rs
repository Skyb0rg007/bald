//! wasm32 static linker. Unsupported semantics fail before publishing output.
#![forbid(unsafe_code)]
mod archive;
mod binary;
mod link;
mod lto;
mod object;
mod types;

use anyhow::{Context, Result, bail, ensure};
use std::path::PathBuf;

#[derive(Debug)]
pub struct Options {
    pub output: PathBuf,
    pub lto_library: Option<PathBuf>,
    pub lto_cache: Option<PathBuf>,
    pub llvm_args: Vec<String>,
    pub initial_heap: u32,
    pub no_growable_memory: bool,
    pub strip_debug: bool,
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
    pub growable_table: bool,
    pub entry: Option<String>,
    pub allow_undefined: bool,
    pub gc: bool,
    pub stack_size: u32,
    pub stack_first: bool,
    pub global_base: Option<u32>,
    pub threads: Option<usize>,
    pub initial_memory: Option<u32>,
    pub max_memory: Option<u32>,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            output: "a.out.wasm".into(),
            lto_library: None,
            lto_cache: None,
            llvm_args: vec![],
            initial_heap: 0,
            no_growable_memory: false,
            strip_debug: false,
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
            growable_table: false,
            entry: Some("_start".into()),
            allow_undefined: false,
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
            "--no-growable-memory" => opts.no_growable_memory = true,
            "--table-base" => ensure!(value()? == "1", "only table base 1 is supported"),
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
                    "bald --wasm [options] objects...\nwasm32 static linker\n  -o FILE  --no-entry  --entry=NAME  --export=NAME  --export-all\n  --export-if-defined=NAME  --export-dynamic  -u NAME\n  --allow-undefined  --[no-]gc-sections  -L DIR  -l NAME\n  --whole-archive  --no-whole-archive  -z stack-size=BYTES\n  --stack-first  --global-base=BYTES  --initial-heap=BYTES\n  --initial-memory=BYTES  --max-memory=BYTES  --no-growable-memory\n  --import-memory[=MODULE,NAME]  --export-memory[=NAME]\n  --export-table  --growable-table  --threads=N  --no-threads\n  --lto-library=PATH  --thinlto-cache-dir=DIR  -mllvm OPTION\n  --strip-debug  --strip-all\nMemory64, shared memory, dynamic linking and relocatable output are unsupported."
                );
                return Ok(());
            }
            "--version" | "-v" => {
                println!("bald-wasm {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "-m" => ensure!(
                value()? == "wasm32",
                "only the wasm32 emulation is supported"
            ),
            "-o" | "--output" => opts.output = value()?.into(),
            "--undefined" | "-u" => opts.undefined.push(value()?.to_owned()),
            "--export-dynamic" => opts.export_dynamic = true,
            "--no-export-dynamic" => opts.export_dynamic = false,
            "--fatal-warnings" | "--no-fatal-warnings" => {}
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
            "--allow-undefined" | "--import-undefined" => opts.allow_undefined = true,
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
                libraries.push((opts.inputs.len(), n.to_owned()));
                opts.inputs.push((Default::default(), whole));
            }
            "--" => {
                opts.inputs.extend(args.map(|a| (a.into(), whole)));
                break;
            }
            _ if arg.starts_with("-u") => opts.undefined.push(arg[2..].to_owned()),
            _ if arg.starts_with("-L") => search.push(arg[2..].into()),
            _ if arg.starts_with("-l") => {
                libraries.push((opts.inputs.len(), arg[2..].to_owned()));
                opts.inputs.push((Default::default(), whole));
            }
            _ if arg.starts_with('-') => bail!("unsupported WebAssembly option: {arg}"),
            _ => opts.inputs.push((arg.into(), whole)),
        }
    }
    for (index, n) in libraries {
        opts.inputs[index].0 = library(&n, &search)?;
    }
    ensure!(!opts.inputs.is_empty(), "no WebAssembly input files");
    let bytes = link::link(&opts)?;
    // Validation catches malformed instruction streams as well as linker mistakes.
    // Keep this enabled until the backend's object validation is comprehensive.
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
fn library(name: &str, search: &[PathBuf]) -> Result<PathBuf> {
    let filename = name
        .strip_prefix(':')
        .map(str::to_owned)
        .unwrap_or_else(|| format!("lib{name}.a"));
    search
        .iter()
        .map(|dir| dir.join(&filename))
        .find(|p| p.is_file())
        .with_context(|| format!("cannot find library {name}"))
}
