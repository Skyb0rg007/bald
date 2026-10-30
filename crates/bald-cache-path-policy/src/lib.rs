//! Cache files occupy a private namespace and must never replace link artifacts.
use anyhow::{Context as _, Result};
use bald_env::CacheMode;
use std::path::{Component, Path, PathBuf};
pub mod conflict;
mod namespace;
pub mod opened;

#[derive(Clone, PartialEq, Eq)]
pub struct CachePaths {
    base: PathBuf,
    base_name_start: usize,
    identity: Option<(u64, u64)>,
}
impl CachePaths {
    /// Explicit cache paths reserve their basename and every derived side-file.
    pub fn explicit(mode: &CacheMode) -> Option<Self> {
        let CacheMode::Path(path) = mode else {
            return None;
        };
        let base = absolute(path);
        let base_name_start = base.as_os_str().as_encoded_bytes().len() - tail_name(&base).len();
        let identity = bald_input_cache_io::stat_path(&base)
            .map(|(_, identity)| (identity.device, identity.inode));
        Some(Self {
            identity,
            base_name_start,
            base,
        })
    }
    #[inline(always)]
    pub fn check(&self, path: &Path) -> Result<()> {
        let name = tail_name(path);
        let base_name = &self.base.as_os_str().as_encoded_bytes()[self.base_name_start..];
        if namespace::contains(name, base_name) {
            return self.check_namespace(path);
        }
        Ok(())
    }
    /// Reuse an already opened input's identity; ordinary inputs incur no stat.
    pub fn check_opened(
        &self,
        path: &Path,
        file: Option<&std::fs::File>,
        metadata: Option<&std::fs::Metadata>,
    ) -> Result<()> {
        let Some(expected) = self.identity else {
            return Ok(());
        };
        #[cfg(unix)]
        let identity = metadata.map(bald_input_cache_io::stat_id).or_else(|| {
            file.and_then(|file| file.metadata().ok())
                .as_ref()
                .map(bald_input_cache_io::stat_id)
        });
        #[cfg(windows)]
        let identity = match (file, metadata) {
            (Some(file), Some(metadata)) => bald_input_name::file_identity(file, metadata),
            _ => bald_input_cache_io::stat_path(path).map(|(_, identity)| identity),
        };
        if identity.is_some_and(|identity| expected == (identity.device, identity.inode)) {
            return Err(conflict::error(path, "input file"));
        }
        Ok(())
    }
    /// No-follow changes no ordinary open. A final-name symlink is resolved
    /// only on that uncommon path, so aliases of derived cache files are safe.
    pub fn open_input(&self, path: &Path) -> Result<(std::fs::File, Option<std::fs::Metadata>)> {
        self.open_protected(path, false)
            .with_context(|| format!("cannot open {}", path.display()))
    }
    /// Routing inspects ordinary files only; never wait for a FIFO producer.
    pub fn inspect_input(&self, path: &Path) -> Result<(std::fs::File, Option<std::fs::Metadata>)> {
        self.check(path)?;
        self.open_protected(path, true)
    }
    fn open_protected(
        &self,
        path: &Path,
        nonblocking: bool,
    ) -> Result<(std::fs::File, Option<std::fs::Metadata>)> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            match std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | if nonblocking { libc::O_NONBLOCK } else { 0 })
                .open(path)
            {
                Ok(file) => return Ok((file, None)),
                Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {}
                Err(error) => return Err(error.into()),
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
            let file = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(0x00200000)
                .open(path)?;
            let metadata = file.metadata()?;
            if metadata.file_attributes() & 0x400 == 0 {
                return Ok((file, Some(metadata)));
            }
        }
        let target = std::fs::canonicalize(path)?;
        self.check(&target)?;
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.custom_flags(if nonblocking { libc::O_NONBLOCK } else { 0 });
        }
        #[cfg(not(unix))]
        let _ = nonblocking;
        Ok((options.open(path)?, None))
    }
    /// Declared side files are few and may intentionally swallow later I/O errors.
    pub fn check_declared(&self, path: &Path) -> Result<()> {
        self.check(path)?;
        if let Ok(metadata) = std::fs::symlink_metadata(path) {
            if metadata.file_type().is_symlink() {
                match std::fs::canonicalize(path) {
                    Ok(target) => self.check(&target)?,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        self.check_dangling(path)?;
                    }
                    Err(error) => return Err(error.into()),
                }
                if let Some((metadata, _)) = bald_input_cache_io::stat_path(path) {
                    self.check_opened(path, None, Some(&metadata))?;
                }
            } else {
                self.check_opened(path, None, Some(&metadata))?;
            }
        }
        Ok(())
    }
    #[cold]
    fn check_dangling(&self, path: &Path) -> Result<()> {
        let mut path = path.to_owned();
        for _ in 0..=40 {
            let target = match std::fs::read_link(&path) {
                Ok(target) => target,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::InvalidInput
                    ) =>
                {
                    return Ok(());
                }
                Err(error) => return Err(error.into()),
            };
            path = path.parent().unwrap_or(Path::new(".")).join(target);
            self.check(&path)?;
        }
        anyhow::bail!(
            "too many symbolic links in declared output {}",
            path.display()
        )
    }
    #[cold]
    fn check_namespace(&self, path: &Path) -> Result<()> {
        let path = normalized(path);
        let normalized_base = normalized(&self.base);
        let base = normalized_base.as_os_str().as_encoded_bytes();
        let name = path.as_os_str().as_encoded_bytes();
        if namespace::contains(name, base) {
            return Err(conflict::error(&path, "link file"));
        }
        Ok(())
    }
}

#[inline]
fn tail_name(path: &Path) -> &[u8] {
    let bytes = path.as_os_str().as_encoded_bytes();
    let separator = if cfg!(windows) {
        memchr::memrchr2(b'/', b'\\', bytes)
    } else {
        memchr::memrchr(b'/', bytes)
    };
    separator.map_or(bytes, |at| &bytes[at + 1..])
}
fn absolute(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir().unwrap_or_default().join(path)
    }
}
fn normalized(path: &Path) -> PathBuf {
    let absolute = absolute(path);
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
    paths.check_declared(&args.common.output)?;
    if args.common.output_name.as_os_str() != args.common.output.as_os_str()
        && args.common.output_name != args.common.output
    {
        paths.check_declared(&args.common.output_name)?;
    }
    for path in args
        .pe
        .natvis
        .iter()
        .chain(&args.pe.manifest_inputs)
        .chain(args.pe.pdb_streams.iter().map(|(_, path)| path))
    {
        paths.check_declared(path)?;
    }
    for path in args.macho.ast_paths.iter().map(Path::new) {
        paths.check_declared(path)?;
    }
    for path in &args.common.aux_files {
        paths.check_declared(path)?;
    }
    // Expand these few optional paths directly: an ordinary link constructs
    // no temporary option array and performs no iterator bounds checks.
    macro_rules! declared {
        ($($path:expr),+ $(,)?) => { $(
            if let Some(path) = $path { paths.check_declared(path)?; }
        )+ };
    }
    declared!(
        args.common.map_file.as_deref(),
        args.common.dependency_file.as_deref(),
        args.common.time_trace.as_deref(),
        args.common.reproduce.as_deref(),
        args.macho.dependency_info.as_deref(),
        args.macho.object_path_lto.as_deref(),
        args.macho.bundle_loader.as_deref(),
        args.pe.stub.as_deref(),
        args.pe.pdb.as_deref(),
        args.pe.map.as_deref(),
        args.pe.lld_map.as_deref(),
        args.pe.out_implib.as_deref(),
        args.pe.output_def.as_deref(),
        args.pe.base_file.as_deref(),
        args.pe.manifest_file.as_deref(),
        args.pe.print_symbol_order.as_deref(),
    );
    // Cache identities bind the namespace; full loads check every opened input.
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
    pub fn preserve_cache(&mut self) {
        self.cache = None;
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
