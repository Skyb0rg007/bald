//! Cache files occupy a private namespace and must never replace link artifacts.
use anyhow::{Context as _, Result, bail};
use bald_env::CacheMode;
use std::path::{Component, Path, PathBuf};

#[derive(Clone)]
pub struct CachePaths {
    base: PathBuf,
    temporary: PathBuf,
    base_name_at: usize,
    temporary_name_at: usize,
    name_heads: [Option<u32>; 2],
    identities: [Option<(u64, u64)>; 2],
}
impl CachePaths {
    /// Explicit cache paths reserve their basename and every derived side-file.
    pub fn explicit(mode: &CacheMode) -> Option<Self> {
        let CacheMode::Path(path) = mode else {
            return None;
        };
        let base = absolute(path);
        let temporary = base.with_extension(format!("bald-cache.tmp.{}", std::process::id()));
        let base_name = tail_name(&base);
        let temporary_name = tail_name(&temporary);
        let head = |name: &[u8]| {
            name.get(..4)
                .map(|head| u32::from_ne_bytes(head.try_into().unwrap()))
        };
        let name_heads = [head(base_name), head(temporary_name)];
        let base_name_at = base.as_os_str().as_encoded_bytes().len() - base_name.len();
        let temporary_name_at =
            temporary.as_os_str().as_encoded_bytes().len() - temporary_name.len();
        let identities = [&base, &temporary].map(|path| {
            bald_input_cache_io::stat_path(path)
                .map(|(_, identity)| (identity.device, identity.inode))
        });
        Some(Self {
            identities,
            base_name_at,
            temporary_name_at,
            name_heads,
            base,
            temporary,
        })
    }
    #[inline(always)]
    pub fn check(&self, path: &Path) -> Result<()> {
        let name = tail_name(path);
        // Ordinary inputs need no full prefix comparison, allocation, or stat.
        // Short cache names retain the complete comparison below.
        if let [Some(base), Some(temporary)] = self.name_heads {
            let Some(head) = name.get(..4) else {
                return Ok(());
            };
            let head = u32::from_ne_bytes(head.try_into().unwrap());
            if head != base && head != temporary {
                return Ok(());
            }
        }
        let base_name = &self.base.as_os_str().as_encoded_bytes()[self.base_name_at..];
        let temporary_name =
            &self.temporary.as_os_str().as_encoded_bytes()[self.temporary_name_at..];
        if name == base_name
            || name
                .strip_prefix(base_name)
                .is_some_and(|tail| tail.starts_with(b"."))
            || name == temporary_name
        {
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
        #[cfg(unix)]
        let identity = {
            let _ = file;
            metadata.map(bald_input_cache_io::stat_id)
        };
        #[cfg(windows)]
        let identity = match (file, metadata) {
            (Some(file), Some(metadata)) => bald_input_name::file_identity(file, metadata),
            _ => bald_input_cache_io::stat_path(path).map(|(_, identity)| identity),
        };
        if identity.is_some_and(|identity| {
            self.identities
                .contains(&Some((identity.device, identity.inode)))
        }) {
            bail!(
                "BALD_CACHE namespace conflicts with input file {}",
                path.display()
            );
        }
        Ok(())
    }
    /// No-follow changes no ordinary open. A final-name symlink is resolved
    /// only on that uncommon path, so aliases of derived cache files are safe.
    pub fn open_input(&self, path: &Path) -> Result<(std::fs::File, Option<std::fs::Metadata>)> {
        self.open_protected(path)
            .with_context(|| format!("cannot open {}", path.display()))
    }
    fn open_protected(&self, path: &Path) -> Result<(std::fs::File, Option<std::fs::Metadata>)> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            match std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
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
        Ok((std::fs::File::open(path)?, None))
    }
    /// Declared side files are few and may intentionally swallow later I/O errors.
    pub fn check_declared(&self, path: &Path) -> Result<()> {
        self.check(path)?;
        if let Ok(metadata) = std::fs::symlink_metadata(path) {
            if metadata.file_type().is_symlink() {
                self.check(&std::fs::canonicalize(path)?)?;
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
    fn check_namespace(&self, path: &Path) -> Result<()> {
        let path = normalized(path);
        let normalized_base = normalized(&self.base);
        let base = normalized_base.as_os_str().as_encoded_bytes();
        let name = path.as_os_str().as_encoded_bytes();
        if path == normalized(&self.temporary)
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
    for path in [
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
    ]
    .into_iter()
    .flatten()
    {
        paths.check_declared(path)?;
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
