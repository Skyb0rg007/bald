//! Emit distributed ThinLTO indexes using LLVMgold in a separate process.
//!
//! LLVMgold's index-only backend exits its host. Isolating that backend lets
//! the normal link also emit indexes, using exactly the same resolutions.
pub mod skipped;
use anyhow::{Context, Result, bail, ensure};
use bald_lto::{InputFdPolicy, LtoPlugin};
use std::ffi::c_int;
use std::io::Write;
use std::path::{Path, PathBuf};

const WORKER: &str = "--bald-lto-index-worker";
const MAGIC: &[u8] = b"bald-lto-index-v1\0";

pub struct Plan<'link> {
    plugin: String,
    options: Vec<String>,
    output: String,
    kind: c_int,
    wrap: Vec<String>,
    pub only: bool,
    native: Option<(String, String)>,
    list: Option<PathBuf>,
    pub inputs: Vec<(usize, String, &'link [u8])>,
}

impl<'link> Plan<'link> {
    /// Separate host-side options from the arguments LLVMgold understands.
    pub fn take(
        plugin: &str,
        options: &mut Vec<String>,
        output: &Path,
        kind: c_int,
        wrap: &[String],
    ) -> Option<Self> {
        let emit = options.iter().any(|s| s == "bald-thinlto-emit-index-files");
        let only = options
            .iter()
            .any(|s| s == "thinlto-index-only" || s.starts_with("thinlto-index-only="));
        let list = options
            .iter()
            .rev()
            .find_map(|s| s.strip_prefix("thinlto-index-only=").map(PathBuf::from));
        let native = options
            .iter()
            .rev()
            .find(|s| {
                s.starts_with("bald-thinlto-native-prefix=")
                    || s.starts_with("thinlto-prefix-replace=")
            })
            .and_then(|s| {
                let value = s.strip_prefix("bald-thinlto-native-prefix=")?;
                let (_, rest) = value.split_once(';')?;
                let (new, native) = rest.split_once(';')?;
                (!native.is_empty()).then(|| (new.to_owned(), native.to_owned()))
            });
        options.retain(|s| !s.starts_with("bald-thinlto-"));
        if !emit && !only {
            return None;
        }
        // Keep existing index-only links on the plugin's direct exit path.
        // A separate host is needed only to rewrite a native-prefix file list
        // or to continue linking after the index backend exits.
        if only && (native.is_none() || list.is_none()) {
            return None;
        }
        let mut worker_options = options.clone();
        if !only {
            worker_options.push("thinlto-index-only".to_owned());
        }
        options.retain(|s| s != "thinlto-index-only" && !s.starts_with("thinlto-index-only="));
        Some(Self {
            plugin: plugin.to_owned(),
            options: worker_options,
            output: output.display().to_string(),
            kind,
            wrap: wrap.to_vec(),
            only,
            native,
            list,
            inputs: Vec::new(),
        })
    }

    pub fn emit(&self, resolutions: &[(usize, Vec<c_int>)]) -> Result<()> {
        let directory = tempfile::Builder::new()
            .prefix("bald-thin-index-")
            .tempdir()?;
        let path = directory.path().join("request");
        let mut file = std::io::BufWriter::new(std::fs::File::create(&path)?);
        file.write_all(MAGIC)?;
        blob(&mut file, self.plugin.as_bytes())?;
        blob(&mut file, self.output.as_bytes())?;
        number(&mut file, self.kind as u64)?;
        strings(&mut file, &self.options)?;
        strings(&mut file, &self.wrap)?;
        number(&mut file, self.inputs.len() as u64)?;
        for (handle, name, data) in &self.inputs {
            blob(&mut file, name.as_bytes())?;
            blob(&mut file, data)?;
            let values = &resolutions
                .iter()
                .find(|(index, _)| index == handle)
                .context("missing ThinLTO index resolution")?
                .1;
            number(&mut file, values.len() as u64)?;
            for &value in values {
                number(&mut file, value as u64)?;
            }
        }
        file.flush()?;
        drop(file);
        let status = std::process::Command::new(std::env::current_exe()?)
            .env_remove("BALD_INTERNAL_VERIFY_OUTPUT")
            .arg(WORKER)
            .arg(&path)
            .status()
            .context("starting ThinLTO index backend")?;
        ensure!(status.success(), "ThinLTO index backend failed: {status}");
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
        Ok(())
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
            .context("ThinLTO index request value is too large")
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
    let data = std::fs::read(path).context("reading ThinLTO index request")?;
    let mut request = Reader(&data);
    ensure!(
        request.bytes(MAGIC.len())? == MAGIC,
        "invalid ThinLTO index request"
    );
    let path = request.string()?;
    let output = request.string()?;
    let kind = c_int::try_from(request.number()?)?;
    let options = request.strings()?;
    let wrap = request.strings()?;
    let mut plugin = LtoPlugin::load(
        &path,
        &options,
        &output,
        kind,
        InputFdPolicy::RetainThroughFinish,
        &wrap,
        None,
    )?;
    let mut resolutions = Vec::new();
    for _ in 0..request.number()? {
        let name = request.string()?;
        let bytes = request.blob()?;
        let handle = plugin
            .claim(&name, bytes)?
            .context("index backend declined claimed IR")?;
        let symbols = plugin.take_symbols(handle);
        let values: Vec<c_int> = (0..request.number()?)
            .map(|_| Ok(c_int::try_from(request.number()?)?))
            .collect::<Result<_>>()?;
        ensure!(
            symbols.len() == values.len(),
            "index backend symbol table changed"
        );
        resolutions.push((handle, values));
    }
    ensure!(request.0.is_empty(), "trailing ThinLTO index request data");
    plugin.finish(resolutions)?;
    bail!("ThinLTO index backend returned without completing its index-only run")
}

/// Internal dispatch after response expansion and before normal parsing.
pub fn maybe_run_worker(argv: &[&str]) -> Option<Result<()>> {
    if argv.first().copied() != Some(WORKER) {
        return None;
    }
    Some((|| {
        ensure!(argv.len() == 2, "expected one ThinLTO index request path");
        worker(Path::new(argv[1]))
    })())
}
