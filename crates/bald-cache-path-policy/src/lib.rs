//! Cache files occupy a private namespace and must never replace link artifacts.
use anyhow::{Result, bail};
use bald_env::CacheMode;
use std::path::{Component, Path, PathBuf};

#[derive(Clone)]
pub struct CachePaths {
    base: PathBuf,
    temporary: PathBuf,
}
impl CachePaths {
    /// Explicit cache paths reserve their basename and every derived side-file.
    pub fn explicit(mode: &CacheMode) -> Option<Self> {
        let CacheMode::Path(path) = mode else {
            return None;
        };
        Some(Self {
            base: normalized(path),
            temporary: normalized(
                &path.with_extension(format!("bald-cache.tmp.{}", std::process::id())),
            ),
        })
    }
    pub fn check(&self, path: &Path) -> Result<()> {
        // Different basenames cannot be replaced by this cache namespace.
        // Most inputs stop here without a path lookup or allocation.
        let Some(name) = path.file_name() else {
            return Ok(());
        };
        let Some(base_name) = self.base.file_name() else {
            return Ok(());
        };
        let name = name.as_encoded_bytes();
        let base_name = base_name.as_encoded_bytes();
        if name != base_name
            && !name
                .strip_prefix(base_name)
                .is_some_and(|tail| tail.starts_with(b"."))
            && self
                .temporary
                .file_name()
                .is_none_or(|temporary| temporary.as_encoded_bytes() != name)
        {
            return Ok(());
        }
        let path = normalized(path);
        let base = self.base.as_os_str().as_encoded_bytes();
        let name = path.as_os_str().as_encoded_bytes();
        if path == self.temporary
            || name == base
            || name
                .strip_prefix(base)
                .is_some_and(|tail| tail.starts_with(b"."))
        {
            bail!(
                "BALD_CACHE namespace conflicts with link file {}",
                path.display()
            );
        }
        Ok(())
    }
}
fn normalized(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir().unwrap_or_default().join(path)
    };
    if let Some(parent) = absolute.parent()
        && let Ok(parent) = std::fs::canonicalize(parent)
        && let Some(name) = absolute.file_name()
    {
        return parent.join(name);
    }
    let mut out = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            component @ (Component::Prefix(_) | Component::RootDir | Component::Normal(_)) => {
                out.push(component.as_os_str())
            }
        }
    }
    out
}
/// Validate declared outputs before any output/cache publisher can run.
pub fn native(args: &bald_args_types::Args<'_>, mode: &CacheMode) -> Result<Option<CachePaths>> {
    let Some(paths) = CachePaths::explicit(mode) else {
        return Ok(None);
    };
    paths.check(&args.common.output)?;
    paths.check(&args.common.output_name)?;
    for path in &args.common.aux_files {
        paths.check(path)?;
    }
    for path in [
        args.common.map_file.as_deref(),
        args.common.dependency_file.as_deref(),
        args.common.time_trace.as_deref(),
        args.common.reproduce.as_deref(),
        args.macho.dependency_info.as_deref(),
        args.macho.object_path_lto.as_deref(),
        args.pe.pdb.as_deref(),
        args.pe.map.as_deref(),
        args.pe.lld_map.as_deref(),
        args.pe.out_implib.as_deref(),
        args.pe.output_def.as_deref(),
        args.pe.base_file.as_deref(),
        args.pe.manifest_file.as_deref(),
        args.pe.print_symbol_order.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        paths.check(path)?;
    }
    for input in &args.common.inputs {
        let path = match &input.kind {
            bald_args_common::InputKind::File(path) => Path::new(path.as_ref()),
            bald_args_common::InputKind::ScriptFile(script) => script.path.as_path(),
            bald_args_common::InputKind::NativeFile(path) => path.as_path(),
            bald_args_common::InputKind::Lib(_) | bald_args_common::InputKind::Framework(_) => {
                continue;
            }
        };
        paths.check(&bald_chroot::resolve(args.common.chroot.as_deref(), path))?;
    }
    Ok(Some(paths))
}
/// GNU ld removes stale ordinary output files after a failed link.
pub struct FailedOutput {
    output: Option<PathBuf>,
    cache: Option<PathBuf>,
}
impl FailedOutput {
    pub fn new(output: Option<&Path>, mode: &CacheMode) -> Self {
        Self {
            output: output.map(Path::to_owned),
            cache: output.and_then(|out| match mode {
                CacheMode::Disabled => None,
                CacheMode::Default => bald_env::default_cache_path(out),
                CacheMode::Path(path) => Some(path.clone()),
            }),
        }
    }
    pub fn commit(&mut self) {
        self.output = None;
    }
}
impl Drop for FailedOutput {
    fn drop(&mut self) {
        let Some(output) = &self.output else {
            return;
        };
        if std::fs::metadata(output).is_ok_and(|md| md.is_file()) {
            let _ = std::fs::remove_file(output);
        }
        if let Some(cache) = &self.cache {
            use std::io::Read as _;
            let mut magic = [0; 8];
            if std::fs::File::open(cache)
                .and_then(|mut file| file.read_exact(&mut magic))
                .is_ok()
                && &magic == b"BALDHCE\0"
            {
                let _ = std::fs::remove_file(cache);
            }
        }
    }
}

/// An input named on the command line by path (not a `-l` search, which
/// GNU ld exempts) that is the existing output file, which the link would
/// overwrite.
pub fn input_named_as_output(
    parsed: &bald_args_types::Args<'_>,
    output: &bald_special_output::OutputFile,
) -> Option<String> {
    let root = parsed.common.chroot.as_deref();
    let files = parsed
        .common
        .inputs
        .iter()
        .filter_map(|input| match &input.kind {
            bald_args_common::InputKind::File(path) => Some(path.as_ref()),
            bald_args_common::InputKind::NativeFile(_)
            | bald_args_common::InputKind::ScriptFile(_)
            | bald_args_common::InputKind::Lib(_)
            | bald_args_common::InputKind::Framework(_) => None,
        });
    let resolve = |name| bald_chroot::resolve(root, std::path::Path::new(name));
    // An input through a symbolic link of another name is caught as the ELF
    // link opens it (`bald_input_load`), without a lookup of every input
    // here; --just-symbols names few.
    let mut files = files
        .filter(|&name| output.is_named_like(&resolve(name)))
        .chain(
            (parsed.elf.linking.just_symbols.iter().map(String::as_str))
                .filter(|&name| output.is(&resolve(name))),
        );
    files.next().map(str::to_owned)
}
