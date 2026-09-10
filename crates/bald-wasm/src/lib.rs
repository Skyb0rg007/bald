//! Initial wasm32 static linker. Unsupported semantics fail before publishing output.
#![forbid(unsafe_code)]
mod binary;
mod link;
mod object;
mod types;

use anyhow::{Context, Result, bail, ensure};
use std::path::PathBuf;

#[derive(Debug)]
pub struct Options {
    pub output: PathBuf,
    pub inputs: Vec<(PathBuf, bool)>,
    pub exports: Vec<String>,
    pub export_all: bool,
    pub entry: Option<String>,
    pub allow_undefined: bool,
    pub gc: bool,
    pub stack_size: u32,
    pub threads: Option<usize>,
    pub initial_memory: Option<u32>,
    pub max_memory: Option<u32>,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            output: "a.out.wasm".into(),
            inputs: vec![],
            exports: vec![],
            export_all: false,
            entry: Some("_start".into()),
            allow_undefined: false,
            gc: true,
            stack_size: 65536,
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
            "--wasm" => {}
            "--help" | "-h" => {
                println!(
                    "bald --wasm [options] objects...\nInitial wasm32 static linker\n  -o FILE  --no-entry  --entry=NAME  --export=NAME  --export-all\n  --allow-undefined  --[no-]gc-sections  -L DIR  -l NAME\n  --whole-archive  --no-whole-archive  -z stack-size=BYTES\n  --threads=N  --no-threads (archive expansion)\n  --initial-memory=BYTES  --max-memory=BYTES\nDebug/custom sections are stripped. LTO, COMDAT, TLS, defined globals,\nshared libraries, and memory64 are not yet supported."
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
            "--export" => opts.exports.push(value()?.to_owned()),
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
            "--strip-all" | "--strip-debug" | "-s" | "-S" => {}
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
                opts.inputs.push((library(n, &search)?, whole));
            }
            "--" => {
                opts.inputs.extend(args.map(|a| (a.into(), whole)));
                break;
            }
            _ if arg.starts_with("-L") => search.push(arg[2..].into()),
            _ if arg.starts_with("-l") => opts.inputs.push((library(&arg[2..], &search)?, whole)),
            _ if arg.starts_with('-') => bail!("unsupported WebAssembly option: {arg}"),
            _ => opts.inputs.push((arg.into(), whole)),
        }
    }
    ensure!(!opts.inputs.is_empty(), "no WebAssembly input files");
    let bytes = link::link(&opts)?;
    // Validation catches malformed instruction streams as well as linker mistakes.
    // Keep this enabled until the backend's object validation is comprehensive.
    wasmparser::Validator::new()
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
