//! Coordinate isolated GNU LTO plugin sessions and LLVMgold index backends.
//!
//! Ordinary LLVMgold codegen claims and compiles in one dedicated process.
//! Its index-only backend exits its host. Isolating that backend lets
//! the normal link also emit indexes, using exactly the same resolutions.
//! Assembly and LLVM tasks use a status-aware completion hook on glibc; other hosts
//! retain the isolated worker so each module gets its LLD output name.
mod compile;
pub mod host;
#[cfg(unix)]
mod remote;
pub mod skipped;
use anyhow::{Context, Result, bail, ensure};
use bald_error::implementation::{integer_context as int_context, io_context as io_lit};
use bald_lto::{InputFdPolicy, LtoPlugin};
use bald_lto_control::Control;
use std::ffi::c_int;
use std::io::Write;
use std::path::{Path, PathBuf};

const WORKER: &str = "--bald-lto-index-worker";
const MAGIC: &[u8] = b"bald-lto-index\0";

pub struct Plan<'link> {
    plugin: String,
    options: Vec<String>,
    output: String,
    kind: c_int,
    wrap: Vec<String>,
    pub only: bool,
    pub compilation: bool,
    assembly: bool,
    llvm: bool,
    completion: std::cell::RefCell<Option<bald_lto_assembly::Registration>>,
    staging: Option<tempfile::TempDir>,
    native: Option<(String, String)>,
    list: Option<PathBuf>,
    pub inputs: Vec<(usize, String, &'link [u8])>,
}

/// Bald's ThinLTO and output controls, which the host handles itself.
fn host_side(option: &str) -> bool {
    matches!(
        Control::parse(option),
        Some(Control::EmitIndexFiles | Control::NativePrefix(_) | Control::EmitAsm | Control::EmitLlvm)
    )
}

fn index_only(option: &str) -> bool {
    option == "thinlto-index-only" || option.starts_with("thinlto-index-only=")
}

fn raw_output(option: &str) -> bool {
    matches!(option, "emit-asm" | "emit-llvm")
}

pub fn reports_on_exit(options: &[String]) -> bool {
    bald_lto_assembly::STATUS_HOOK
        && bald_env::isolated::active()
        && options.iter().any(|option| index_only(option) || raw_output(option))
}

impl<'link> Plan<'link> {
    /// Separate host-side options from the arguments LLVMgold understands.
    pub fn take(plugin: &str, options: &mut Vec<String>, output: &Path, kind: c_int, wrap: &[String]) -> Option<Self> {
        let emit = options.iter().any(|s| Control::is(s, &[bald_lto_control::ControlKind::EmitIndexFiles]));
        let only = options.iter().any(|s| index_only(s));
        let llvm = !only && options.iter().any(|s| Control::is(s, &[bald_lto_control::ControlKind::EmitLlvm]));
        let assembly =
            llvm || !only && options.iter().any(|s| Control::is(s, &[bald_lto_control::ControlKind::EmitAsm]));
        let needs_worker = !bald_lto_assembly::STATUS_HOOK && bald_env::isolated::active();
        let direct = !assembly && options.iter().any(|s| raw_output(s));
        if direct && !needs_worker {
            options.retain(|s| !host_side(s));
            return None;
        }
        let list = options.iter().rev().find_map(|s| s.strip_prefix("thinlto-index-only=").map(PathBuf::from));
        let native = options
            .iter()
            .rev()
            .find(|s| {
                matches!(Control::parse(s), Some(Control::NativePrefix(_))) || s.starts_with("thinlto-prefix-replace=")
            })
            .and_then(|s| {
                let Some(Control::NativePrefix(value)) = Control::parse(s) else { return None };
                let (_, rest) = value.split_once(';')?;
                let (new, native) = rest.split_once(';')?;
                (!native.is_empty()).then(|| (new.to_owned(), native.to_owned()))
            });
        options.retain(|s| !host_side(s));
        let compilation = !emit && !only && !assembly && !direct;
        if only && !needs_worker && (native.is_none() || list.is_none()) {
            return None;
        }
        let mut worker_options = options.clone();
        if assembly {
            worker_options.retain(|s| !s.starts_with("obj-path=") && !s.starts_with("thinlto-index-only"));
            if !llvm {
                worker_options.push("emit-asm".to_owned());
            }
            options.retain(|s| !s.starts_with("obj-path="));
            if !llvm {
                options.push("emit-asm".to_owned());
            }
        } else if emit && !only && !direct {
            worker_options.push("thinlto-index-only".to_owned());
        }
        options.retain(|s| !index_only(s));
        Some(Self {
            plugin: plugin.to_owned(),
            options: worker_options,
            output: output.display().to_string(),
            kind,
            wrap: wrap.to_vec(),
            only: only || assembly || direct,
            compilation,
            assembly,
            llvm,
            completion: Default::default(),
            staging: None,
            native,
            list,
            inputs: Vec::new(),
        })
    }

    pub fn set_section_roots(&mut self, roots: &[String]) {
        self.options.retain(|option| !matches!(Control::parse(option), Some(Control::UsedSection(_))));
        self.options.extend(roots.iter().map(|section| Control::UsedSection(section).to_string()));
    }

    pub fn prepare_assembly(&mut self) -> Result<Option<PathBuf>> {
        if !self.assembly || !bald_lto_assembly::STATUS_HOOK {
            return Ok(None);
        }
        let directory = tempfile::Builder::new().prefix("bald-lto-assembly-").tempdir()?;
        let output = directory.path().join("assembly");
        self.staging = Some(directory);
        Ok(Some(output))
    }

    /// False means a direct plugin finish now owns assembly publication.
    pub fn emit(&self, resolutions: &[(usize, Vec<c_int>)]) -> Result<bool> {
        if self.compilation {
            return Ok(false);
        }
        if let Some(directory) = self.staging.as_ref().filter(|_| self.assembly) {
            let publication = bald_lto_assembly::Publication {
                directory: directory.path().to_owned(),
                files: self.assembly_files(&directory.path().join("assembly"))?,
                sidecars: self.saved_stages(&directory.path().join("assembly")),
            };
            if let Some(completion) = bald_lto_assembly::register(publication)? {
                *self.completion.borrow_mut() = Some(completion);
                return Ok(false);
            }
        }
        let directory = tempfile::Builder::new().prefix("bald-thin-index-").tempdir()?;
        let path = directory.path().join("request");
        let output =
            if self.assembly { directory.path().join("assembly").display().to_string() } else { self.output.clone() };
        let mut file = std::io::BufWriter::new(std::fs::File::create(&path)?);
        compile::request(self, resolutions, &output, &mut file)?;
        file.flush()?;
        drop(file);
        let status = std::process::Command::new(std::env::current_exe()?)
            .env_remove("BALD_INTERNAL_VERIFY_OUTPUT")
            .arg(WORKER)
            .arg(&path)
            .status()
            .map_err(|error| io_lit(error, "starting ThinLTO index backend"))?;
        ensure!(status.success(), "ThinLTO index backend failed: {status}");
        if self.assembly {
            self.finish_assembly(&output)?;
        }
        if let (Some((prefix, native)), Some(list)) = (&self.native, &self.list) {
            let text = std::fs::read_to_string(list)?;
            let mut out = String::new();
            for line in text.lines() {
                if let Some(suffix) = line.strip_prefix(prefix) {
                    out.push_str(native);
                    out.push_str(suffix);
                } else {
                    out.push_str(line);
                }
                out.push('\n');
            }
            std::fs::write(list, out)?;
        }
        Ok(true)
    }

    /// Some LLVMgold modes (ThinLTO LLVM emission with saved temporaries)
    /// return successfully instead of exiting. Publish once on that path too.
    pub fn finish_direct_output(&self) -> Result<bool> {
        let Some(completion) = self.completion.borrow_mut().take() else {
            return Ok(false);
        };
        // Disarm before publishing: neither a failed publication nor the final
        // process exit may let the registered callback attempt it a second time.
        drop(completion);
        let directory = self.staging.as_ref().context("missing direct LTO output staging")?;
        self.finish_assembly(&directory.path().join("assembly").to_string_lossy())?;
        Ok(true)
    }

    fn finish_assembly(&self, prefix: &str) -> Result<()> {
        bald_lto_assembly::Publication {
            directory: PathBuf::new(),
            files: self.assembly_files(Path::new(prefix))?,
            sidecars: self.saved_stages(Path::new(prefix)),
        }
        .publish()
    }

    fn saved_stages(&self, prefix: &Path) -> Option<(PathBuf, PathBuf)> {
        self.options
            .iter()
            .any(|option| option == "save-temps")
            .then(|| (prefix.to_owned(), PathBuf::from(&self.output)))
    }

    fn assembly_files(&self, prefix: &Path) -> Result<Vec<(PathBuf, PathBuf)>> {
        let partitions = self
            .options
            .iter()
            .rev()
            .find_map(|option| option.strip_prefix("lto-partitions="))
            .map_or(Ok(1), str::parse::<u32>)?;
        if self.llvm {
            let mut last = partitions;
            for (_, _, bytes) in &self.inputs {
                if bald_llvm_irsymtab::bitstream::is_thin(bytes)? {
                    last += 1;
                }
            }
            ensure!(last > partitions, "missing ThinLTO module for LLVM output");
            let mut source = prefix.as_os_str().to_owned();
            source.push((last - 1).to_string());
            return Ok(vec![(PathBuf::from(source), PathBuf::from(&self.output))]);
        }
        let mut files = Vec::new();
        let mut task_file = |task: u32, module: &Path| {
            let mut source = prefix.as_os_str().to_owned();
            if task != 0 {
                source.push(task.to_string());
            }
            let target = bald_llvm_lto_types::temporary_path(Path::new(&self.output), module, task, "s");
            files.push((PathBuf::from(source), target));
        };
        for task in 0..partitions {
            task_file(task, Path::new("ld-temp.o"));
        }
        let mut task = partitions;
        for (_, name, bytes) in &self.inputs {
            if bald_llvm_irsymtab::bitstream::is_thin(bytes)? {
                task_file(task, Path::new(name));
                task += 1;
            }
        }
        Ok(files)
    }
}

fn number(out: &mut impl Write, value: u64) -> Result<()> {
    out.write_all(&value.to_le_bytes())?;
    Ok(())
}
fn blob(out: &mut impl Write, bytes: &[u8]) -> Result<()> {
    number(out, bytes.len() as u64)?;
    out.write_all(bytes)?;
    Ok(())
}
fn strings(out: &mut impl Write, values: &[String]) -> Result<()> {
    number(out, values.len() as u64)?;
    for value in values {
        blob(out, value.as_bytes())?;
    }
    Ok(())
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn bytes(&mut self, count: usize) -> Result<&'a [u8]> {
        ensure!(count <= self.0.len(), "truncated ThinLTO index request");
        let (head, rest) = self.0.split_at(count);
        self.0 = rest;
        Ok(head)
    }
    fn number(&mut self) -> Result<usize> {
        usize::try_from(u64::from_le_bytes(self.bytes(8)?.try_into().unwrap()))
            .map_err(|e| int_context(e, "ThinLTO index request value is too large"))
    }
    fn blob(&mut self) -> Result<&'a [u8]> {
        let size = self.number()?;
        self.bytes(size)
    }
    fn string(&mut self) -> Result<String> {
        Ok(std::str::from_utf8(self.blob()?)?.to_owned())
    }
    fn strings(&mut self) -> Result<Vec<String>> {
        (0..self.number()?).map(|_| self.string()).collect()
    }
}

fn worker(path: &Path) -> Result<()> {
    let data = std::fs::read(path).map_err(|error| io_lit(error, "reading ThinLTO index request"))?;
    let mut request = Reader(&data);
    ensure!(request.bytes(MAGIC.len())? == MAGIC, "invalid ThinLTO index request");
    let path = request.string()?;
    let output = request.string()?;
    let kind = c_int::try_from(request.number()?)?;
    let options = request.strings()?;
    let wrap = request.strings()?;
    let mut plugin = LtoPlugin::load(&path, &options, &output, kind, InputFdPolicy::RetainThroughFinish, &wrap, None)?;
    let mut resolutions = Vec::new();
    for _ in 0..request.number()? {
        let name = request.string()?;
        let bytes = request.blob()?;
        let handle = plugin.claim(&name, bytes)?.context("index backend declined claimed IR")?;
        let symbols = plugin.take_symbols(handle);
        let values: Vec<c_int> =
            (0..request.number()?).map(|_| Ok(c_int::try_from(request.number()?)?)).collect::<Result<_>>()?;
        ensure!(symbols.len() == values.len(), "index backend symbol table changed");
        resolutions.push((handle, values));
    }
    let result_path = if request.0.is_empty() { None } else { Some(PathBuf::from(request.string()?)) };
    ensure!(request.0.is_empty(), "trailing ThinLTO index request data");
    let generated = plugin.finish(resolutions)?;
    if let Some(path) = result_path {
        return compile::publish(&path, generated);
    }
    // LLVMgold can return after emission when saving ThinLTO temporaries.
    // The parent validates and publishes these outputs before reporting success.
    if options.iter().any(|option| raw_output(option)) {
        return Ok(());
    }
    bail!("ThinLTO index backend returned without completing its index-only run")
}

/// Internal dispatch after response expansion and before normal parsing.
pub fn maybe_run_worker(argv: &[&str]) -> Option<Result<()>> {
    #[cfg(unix)]
    if argv.first().copied() == Some(remote::WORKER) {
        return Some((|| {
            ensure!(argv.len() == 1, "unexpected LTO session arguments");
            remote::serve()
        })());
    }
    if argv.first().copied() != Some(WORKER) {
        return None;
    }
    Some((|| {
        ensure!(argv.len() == 2, "expected one ThinLTO index request path");
        worker(Path::new(argv[1]))
    })())
}

/// The pre-thread CLI worker uses the same protocol as a late exec worker.
#[cfg(unix)]
pub fn serve_session(channel: std::fs::File) -> Result<()> {
    remote::serve_file(channel)
}

#[cfg(all(test, target_os = "linux", target_env = "gnu"))]
mod tests {
    use super::Plan;

    #[test]
    fn returned_emission_publishes_once_and_disarms_the_exit_hook() {
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("out");
        let mut options = vec!["bald-lld-emit-asm".to_owned(), "save-temps".to_owned()];
        let mut plan = Plan::take("unused", &mut options, &output, 0, &[]).unwrap();
        let staged = plan.prepare_assembly().unwrap().unwrap();
        std::fs::write(&staged, b"new assembly").unwrap();
        std::fs::write(staged.with_extension("0.0.preopt.bc"), b"saved bitcode").unwrap();
        let target = directory.path().join("out.lto.s");
        std::fs::write(&target, b"old assembly").unwrap();
        assert!(!plan.emit(&[]).unwrap());
        assert!(plan.finish_direct_output().unwrap());
        assert_eq!(std::fs::read(&target).unwrap(), b"new assembly");
        assert_eq!(std::fs::read(directory.path().join("out.0.0.preopt.bc")).unwrap(), b"saved bitcode");
        assert!(!plan.finish_direct_output().unwrap());
    }

    #[test]
    fn failed_returned_publication_disarms_the_exit_hook_and_preserves_old_output() {
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("out");
        let mut options = vec!["bald-lld-emit-asm".to_owned()];
        let mut plan = Plan::take("unused", &mut options, &output, 0, &[]).unwrap();
        let staged = plan.prepare_assembly().unwrap().unwrap();
        std::fs::write(&staged, b"new assembly").unwrap();
        let target = directory.path().join("out.lto.s");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("old"), b"old output").unwrap();
        assert!(!plan.emit(&[]).unwrap());
        assert!(plan.finish_direct_output().is_err());
        assert!(!plan.finish_direct_output().unwrap());
        assert_eq!(std::fs::read(target.join("old")).unwrap(), b"old output");
    }
}
