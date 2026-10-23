//! Build the helper for an installed LLVM the first time a link needs it.
//!
//! A selected libLTO (say, for bitcode from a newer LLVM than
//! the build SDK) has no helper beside it unless someone built one. When
//! that LLVM's development files are installed (llvm-config, headers and a
//! shared libLLVM) with its clang++, bald compiles the helper from the
//! sources it carries into its private cache, once. A lock serializes
//! concurrent links, the helper is published by an atomic rename after it
//! compiles, and the cache entry is keyed by the LLVM runtime, libLTO's path
//! and the sources, so later links only load it.

use anyhow::{Context, Result};
use bald_llvm_lto_bridge::Compiler;
use bald_llvm_lto_core::runtime::Runtime;
use std::path::{Path, PathBuf};

/// The C++ compiler of the LLVM installation whose `llvm-config` is
/// `config`, if it can build the helper for LLVM `release`; otherwise why
/// not, any failing query included, for the link's error to say.
fn toolchain(config: &Path, release: &str, major: u32) -> std::result::Result<PathBuf, String> {
    let exe = std::env::consts::EXE_SUFFIX;
    let program = config.as_os_str().to_owned();
    let query = |args: &[&str]| {
        bald_lto_build_lib::sdk::query(&program, args).map_err(|error| format!("{error:#}"))
    };
    let reported = query(&["--version"])?;
    if reported != release {
        return Err(format!(
            "{} is LLVM {reported}, not {release}",
            config.display()
        ));
    }
    let header = PathBuf::from(query(&["--includedir"])?).join("llvm/LTO/LTO.h");
    if !header.is_file() {
        return Err(format!(
            "{} is missing (on Debian and Ubuntu, install llvm-{major}-dev)",
            header.display()
        ));
    }
    if query(&["--shared-mode", "lto", "all-targets"])? != "shared" {
        return Err(format!("LLVM {release} is not built as a shared library"));
    }
    let cxx = PathBuf::from(query(&["--bindir"])?).join(format!("clang++{exe}"));
    if !cxx.is_file() {
        return Err(format!(
            "{} is missing (on Debian and Ubuntu, install clang-{major})",
            cxx.display()
        ));
    }
    Ok(cxx)
}

/// The helper for `library` (whose LLVM is `runtime`), built now or by an
/// earlier link; `Ok(Err(why))` when this LLVM installation cannot build one.
pub(crate) fn helper(
    library: &Path,
    runtime: &Runtime,
) -> Result<std::result::Result<PathBuf, String>> {
    let version = runtime.version();
    let release = version.strip_prefix("LLVM version ").unwrap_or(version);
    let major = crate::adapter::llvm_major(version).context("cannot determine libLTO version")?;
    let library = library.canonicalize()?;
    let mut key = format!("{version}\0{}\0", library.display()).into_bytes();
    for (name, text) in bald_lto_build_lib::sources::SOURCES {
        key.extend_from_slice(name.as_bytes());
        key.push(0);
        key.extend_from_slice(text.as_bytes());
    }
    let hash: String = bald_sha256::sha256(&key)[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let name = format!(
        "{}bald-lto-{major}{}",
        std::env::consts::DLL_PREFIX,
        std::env::consts::DLL_SUFFIX
    );
    // Defer cache errors until an SDK is available: Mach-O can use libLTO
    // without a helper when neither a cached helper nor an SDK is available.
    let path = (|| -> Result<PathBuf> {
        let cache = bald_lto_built::builtin::private_directory()?.join("built");
        bald_lto_built::builtin::create_private(&cache)?;
        let directory = cache.join(format!("llvm-{major}-{hash}"));
        bald_lto_built::builtin::create_private(&directory)?;
        Ok(directory.join(name))
    })();
    if let Ok(path) = &path {
        if path.is_file() && Compiler::open(path, runtime).is_ok() {
            return Ok(Ok(path.clone()));
        }
    }
    let Some(prefix) = library.parent().and_then(Path::parent) else {
        return Ok(Err(format!(
            "{} has no installation prefix",
            library.display()
        )));
    };
    let exe = std::env::consts::EXE_SUFFIX;
    let config = prefix.join("bin").join(format!("llvm-config{exe}"));
    if !config.is_file() {
        return Ok(Err(format!(
            "{} is missing (on Debian and Ubuntu, install llvm-{major}-dev)",
            config.display()
        )));
    }
    let cxx = match toolchain(&config, release, major) {
        Ok(cxx) => cxx,
        Err(why) => return Ok(Err(why)),
    };
    let path = path?;
    let directory = path.parent().unwrap();
    let lock = std::fs::File::create(directory.join("lock"))?;
    lock.lock()
        .with_context(|| format!("locking {}", directory.display()))?;
    if path.is_file() && Compiler::open(&path, runtime).is_ok() {
        return Ok(Ok(path));
    }
    eprintln!(
        "bald: building the LTO helper for LLVM {release} into {} (once)",
        directory.display()
    );
    let options = bald_lto_build_lib::options::Options {
        llvm_config: config.into_os_string(),
        cxx: Some(cxx.into_os_string()),
        output: Some(path.clone()),
        install_dir: None,
        sources: None,
        quiet: true,
    };
    // Loading it below checks it against this very LLVM runtime.
    bald_lto_build_lib::build::helper(&options, |_, _, _| Ok(()))
        .with_context(|| format!("building the LTO helper for LLVM {release}"))?;
    Compiler::open(&path, runtime)
        .with_context(|| format!("loading the LTO helper built at {}", path.display()))?;
    Ok(Ok(path))
}

#[cfg(all(test, unix))]
mod tests {
    use super::toolchain;
    use std::os::unix::fs::PermissionsExt;

    /// An llvm-config that reports LLVM 23.1.4, with `include` (holding
    /// LTO.h) and `bin` (holding clang++) under `root`, and fails the
    /// query `failing` names.
    fn fake(root: &std::path::Path, failing: &str) -> std::path::PathBuf {
        for dir in ["include/llvm/LTO", "bin"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        std::fs::write(root.join("include/llvm/LTO/LTO.h"), "").unwrap();
        std::fs::write(root.join("bin/clang++"), "").unwrap();
        let config = root.join("bin/llvm-config");
        let root = root.display();
        std::fs::write(
            &config,
            format!(
                "#!/bin/sh\n\
                 if [ \"$1\" = \"{failing}\" ]; then echo \"$1 broke\" >&2; exit 1; fi\n\
                 case $1 in\n\
                 --version) echo 23.1.4 ;;\n\
                 --includedir) echo {root}/include ;;\n\
                 --shared-mode) echo shared ;;\n\
                 --bindir) echo {root}/bin ;;\n\
                 esac\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o755)).unwrap();
        config
    }

    /// A failing llvm-config query says why bald cannot build the helper,
    /// as the other reasons do, rather than ending the link with its error.
    #[test]
    fn a_failing_llvm_config_query_is_a_reason_not_an_error() {
        let root = tempfile::tempdir().unwrap();
        let config = fake(root.path(), "none");
        assert_eq!(
            toolchain(&config, "23.1.4", 23),
            Ok(root.path().join("bin/clang++"))
        );
        for failing in ["--version", "--includedir", "--shared-mode", "--bindir"] {
            let root = tempfile::tempdir().unwrap();
            let config = fake(root.path(), failing);
            let why = toolchain(&config, "23.1.4", 23).unwrap_err();
            assert!(
                why.contains(&format!("{failing} broke")),
                "{failing}: {why}"
            );
        }
    }
}
