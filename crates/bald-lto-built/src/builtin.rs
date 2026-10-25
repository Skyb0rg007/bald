use anyhow::{Context, Result, ensure};
use std::{
    io::Write,
    path::{Path, PathBuf},
};

include!(concat!(env!("OUT_DIR"), "/built.rs"));

/// The build SDK is a default; explicit runtime selections remain authoritative.
pub fn library_path() -> PathBuf {
    PathBuf::from(LIBRARY)
}

/// The LLVM major of the build SDK's libLTO; `None` for a cross build.
pub fn library_major() -> Option<u32> {
    VERSION.split('.').next()?.parse().ok()
}

/// Whether Cargo built and embedded a helper (it needs a shared LLVM SDK).
pub fn embedded() -> bool {
    !HELPER.is_empty()
}

pub fn library() -> Option<PathBuf> {
    if LIBRARY.is_empty() {
        return None;
    }
    let path = library_path();
    path.is_file().then_some(path)
}

/// Materialize the helper only for a compatible runtime. LLVM's caller also
/// verifies that both libraries share the exact same loaded LLVM instance.
pub fn helper(version: &str) -> Result<Option<PathBuf>> {
    // A cross build embeds no helper.
    if HELPER.is_empty() || version != format!("LLVM version {VERSION}") {
        return Ok(None);
    }
    let hash: String = bald_sha256::sha256(HELPER)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let directory = private_directory()?.join(hash);
    create_private(&directory)?;
    materialize(&directory).map(Some)
}

fn materialize(directory: &Path) -> Result<PathBuf> {
    let path = directory.join(NAME);
    if std::fs::read(&path).is_ok_and(|bytes| bytes == HELPER) {
        return Ok(path);
    }
    let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
    temporary.write_all(HELPER)?;
    if let Err(error) = temporary.persist_noclobber(&path) {
        // Another process may already have published and loaded this DLL.
        // Accept identical bytes without replacing a file that could be live.
        if !std::fs::read(&path).is_ok_and(|bytes| bytes == HELPER) {
            return Err(error).with_context(|| {
                format!(
                    "installing embedded LTO helper {}; remove a corrupt cached helper and retry",
                    path.display()
                )
            });
        }
    }
    Ok(path)
}

/// `$XDG_CACHE_HOME/bald/lto` (or its platform equivalent), private to
/// this user.
pub fn private_directory() -> Result<PathBuf> {
    #[cfg(unix)]
    let root = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".cache")))
        .context("set XDG_CACHE_HOME or HOME to store the embedded LTO helper")?;
    #[cfg(windows)]
    let root = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .context("set LOCALAPPDATA to store the embedded LTO helper")?;
    std::fs::create_dir_all(&root)
        .with_context(|| format!("creating LTO helper cache root {}", root.display()))?;
    let root = root.join("bald");
    create_private(&root)?;
    let root = root.join("lto");
    create_private(&root)?;
    Ok(root)
}

pub fn create_private(path: &Path) -> Result<()> {
    #[cfg_attr(not(unix), expect(unused_mut))]
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => {
            return Err(error)
                .with_context(|| format!("creating LTO helper cache {}", path.display()));
        }
    }
    let metadata = std::fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_dir(),
        "LTO helper cache {} is not a directory",
        path.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: getuid has no preconditions and cannot fail.
        ensure!(
            metadata.uid() == unsafe { libc::getuid() } && metadata.mode() & 0o022 == 0,
            "LTO helper cache {} must be private to this user",
            path.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "lto")]
    use super::{HELPER, helper, library, materialize};
    #[cfg(feature = "lto")]
    use bald_dynamic_library::library::DynamicLibrary;
    #[cfg(feature = "lto")]
    use std::ffi::c_char;

    #[cfg(feature = "lto")]
    #[test]
    fn extracts_and_reuses_the_compiled_helper_and_matches_llvm() -> anyhow::Result<()> {
        assert!(helper("LLVM version 0.0.0").unwrap().is_none());
        let directory = tempfile::tempdir().unwrap();
        let paths = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| materialize(directory.path()).unwrap()))
                .collect();
            threads
                .into_iter()
                .map(|t| t.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert!(paths.iter().all(|p| p == &paths[0]));
        let path = &paths[0];
        assert_eq!(std::fs::read(path).unwrap(), HELPER);
        let modified = std::fs::metadata(path).unwrap().modified().unwrap();
        assert_eq!(&materialize(directory.path()).unwrap(), path);
        assert_eq!(
            std::fs::metadata(path).unwrap().modified().unwrap(),
            modified
        );
        let lto = DynamicLibrary::open(&library().unwrap()).unwrap();
        let compiled = DynamicLibrary::open(path).unwrap();
        type Identity = unsafe extern "C" fn() -> *const c_char;
        let lto_version = bald_dynamic_library::symbol!(&lto, "lto_get_version", Identity);
        let helper_version =
            bald_dynamic_library::symbol!(&compiled, "bald_lto_runtime_identity", Identity);
        // SAFETY: both libraries remain loaded and these entry points use this ABI.
        assert_eq!(unsafe { lto_version() }, unsafe { helper_version() });
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rejects_writable_or_symlinked_cache_directories() {
        use super::create_private;
        use std::os::unix::fs::{PermissionsExt, symlink};
        let root = tempfile::tempdir().unwrap();
        let shared = root.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(
            create_private(&shared)
                .unwrap_err()
                .to_string()
                .contains("private")
        );
        let link = root.path().join("link");
        symlink(root.path(), &link).unwrap();
        assert!(
            create_private(&link)
                .unwrap_err()
                .to_string()
                .contains("not a directory")
        );
    }
}
