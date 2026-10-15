//! Build the helper for an installed LLVM the first time a link needs it.
//!
//! A libLTO that discovery found (say, for bitcode from a newer LLVM than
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

const SOURCES: [(&str, &str); 6] = [
    ("abi.h", include_str!("../../bald-llvm-lto/adapter/abi.h")),
    (
        "main.cpp",
        include_str!("../../bald-llvm-lto/adapter/main.cpp"),
    ),
    (
        "metadata.cpp",
        include_str!("../../bald-llvm-lto/adapter/metadata.cpp"),
    ),
    (
        "native.h",
        include_str!("../../bald-llvm-lto/adapter/native.h"),
    ),
    (
        "request.h",
        include_str!("../../bald-llvm-lto/adapter/request.h"),
    ),
    (
        "selection.h",
        include_str!("../../bald-llvm-lto/adapter/selection.h"),
    ),
];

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
    let query = |args: &[&str]| bald_lto_build::sdk::query(&config.clone().into_os_string(), args);
    match query(&["--version"]) {
        Ok(reported) if reported == release => {}
        Ok(reported) => {
            return Ok(Err(format!(
                "{} is LLVM {reported}, not {release}",
                config.display()
            )));
        }
        Err(error) => return Ok(Err(format!("{error:#}"))),
    }
    let header = PathBuf::from(query(&["--includedir"])?).join("llvm/LTO/LTO.h");
    if !header.is_file() {
        return Ok(Err(format!(
            "{} is missing (on Debian and Ubuntu, install llvm-{major}-dev)",
            header.display()
        )));
    }
    if query(&["--shared-mode", "lto", "all-targets"])? != "shared" {
        return Ok(Err(format!(
            "LLVM {release} is not built as a shared library"
        )));
    }
    let cxx = PathBuf::from(query(&["--bindir"])?).join(format!("clang++{exe}"));
    if !cxx.is_file() {
        return Ok(Err(format!(
            "{} is missing (on Debian and Ubuntu, install clang-{major})",
            cxx.display()
        )));
    }
    let mut key = format!("{version}\0{}\0", library.display()).into_bytes();
    for (name, text) in SOURCES {
        key.extend_from_slice(name.as_bytes());
        key.push(0);
        key.extend_from_slice(text.as_bytes());
    }
    let hash: String = bald_sha256::sha256(&key)[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let cache = bald_lto_built::builtin::private_directory()?.join("built");
    bald_lto_built::builtin::create_private(&cache)?;
    let directory = cache.join(format!("llvm-{major}-{hash}"));
    bald_lto_built::builtin::create_private(&directory)?;
    let name = format!(
        "{}bald-lto-{major}{}",
        std::env::consts::DLL_PREFIX,
        std::env::consts::DLL_SUFFIX
    );
    let path = directory.join(name);
    let ready = || path.is_file() && Compiler::open(&path, runtime).is_ok();
    if ready() {
        return Ok(Ok(path));
    }
    // One link builds; the others wait here, then load what it published.
    let lock = std::fs::File::create(directory.join("lock"))?;
    lock.lock()
        .with_context(|| format!("locking {}", directory.display()))?;
    if ready() {
        return Ok(Ok(path));
    }
    eprintln!(
        "bald: building the LTO helper for LLVM {release} into {} (once)",
        directory.display()
    );
    let sources = tempfile::Builder::new()
        .prefix(".sources-")
        .tempdir_in(&directory)?;
    for (name, text) in SOURCES {
        std::fs::write(sources.path().join(name), text)?;
    }
    let options = bald_lto_build::options::Options {
        llvm_config: config.into_os_string(),
        cxx: Some(cxx.into_os_string()),
        output: Some(path.clone()),
        install_dir: None,
        sources: Some(sources.path().to_owned()),
        quiet: true,
    };
    // Loading it below checks it against this very LLVM runtime.
    bald_lto_build::build::helper(&options, |_, _, _| Ok(()))
        .with_context(|| format!("building the LTO helper for LLVM {release}"))?;
    Compiler::open(&path, runtime)
        .with_context(|| format!("loading the LTO helper built at {}", path.display()))?;
    Ok(Ok(path))
}
