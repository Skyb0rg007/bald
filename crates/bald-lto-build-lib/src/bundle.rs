//! Publish helpers for known LLVM runtime images without copying LLVM itself.
use crate::{
    build::{self, Built},
    options::Options,
    sdk, verify,
};
use anyhow::{Context, Result, ensure};
use bald_dynamic_library::{
    library::{self, DynamicLibrary},
    symbol,
};
use serde_json::{Value, json};
use std::{
    ffi::{CStr, c_char},
    io::Write,
    path::Path,
};

fn digest(bytes: &[u8]) -> String {
    bald_sha256::sha256(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub fn install(
    options: &Options,
    root: &Path,
    check: impl FnOnce(&Path, &str, &Path) -> Result<()>,
) -> Result<Built> {
    std::fs::create_dir_all(root)?;
    let root = root.canonicalize()?;
    let temporary = tempfile::tempdir_in(&root)?;
    let name = format!(
        "{}bald-lto{}",
        std::env::consts::DLL_PREFIX,
        std::env::consts::DLL_SUFFIX
    );
    let output = temporary.path().join(&name);
    let options = Options {
        llvm_config: options.llvm_config.clone(),
        cxx: options.cxx.clone(),
        output: Some(output),
        install_dir: None,
        bundle_dir: None,
        sources: options.sources.clone(),
        quiet: options.quiet,
    };
    let built = build::helper(&options, check)?;
    let lto = sdk::library(&options.llvm_config)?;
    verify::pair(&built.path, &lto)?;
    let library = DynamicLibrary::open(&lto)?;
    type Version = unsafe extern "C" fn() -> *const c_char;
    let version = symbol!(&library, "lto_get_version", Version);
    // SAFETY: the selected SDK owns the static string until library drops.
    let version = unsafe { version() };
    ensure!(
        !version.is_null(),
        "libLTO returned a null runtime identity"
    );
    let image = library::image_path(version.cast())?;
    let runtime_hash = digest(&std::fs::read(&image)?);
    let llvm_version = unsafe { CStr::from_ptr(version) }.to_str()?;
    let bytes = std::fs::read(&built.path)?;
    let helper_hash = digest(&bytes);
    let relative = format!("{runtime_hash}/{helper_hash}/{name}");
    let destination = root.join(&relative);
    std::fs::create_dir_all(destination.parent().unwrap())?;
    if !std::fs::read(&destination).is_ok_and(|old| old == bytes) {
        let mut file = tempfile::NamedTempFile::new_in(destination.parent().unwrap())?;
        file.write_all(&bytes)?;
        file.as_file()
            .set_permissions(std::fs::metadata(&built.path)?.permissions())?;
        file.persist(&destination)
            .context("publishing bundled LTO helper")?;
    }
    // Serializing publication also lets independent SDK builds share a catalog.
    let lock = std::fs::File::create(root.join("helpers.lock"))?;
    lock.lock()?;
    let manifest = root.join("helpers.json");
    let mut catalog: Value = if manifest.try_exists()? {
        serde_json::from_slice(&std::fs::read(&manifest)?)?
    } else {
        json!({"version": 1, "helpers": []})
    };
    ensure!(
        catalog["version"] == 1,
        "unsupported LTO helper catalog version"
    );
    let entries = catalog["helpers"]
        .as_array_mut()
        .context("invalid LTO helper catalog entries")?;
    entries.retain(|entry| entry["runtime_sha256"] != runtime_hash);
    entries.push(json!({
        "llvm_version": llvm_version,
        "runtime_sha256": runtime_hash,
        "helper_sha256": helper_hash,
        "sources_sha256": crate::sources::fingerprint(),
        "helper": relative,
    }));
    entries.sort_by_key(|entry| {
        entry["runtime_sha256"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    });
    let mut file = tempfile::NamedTempFile::new_in(&root)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o644))?;
    }
    serde_json::to_writer_pretty(&mut file, &catalog)?;
    file.write_all(b"\n")?;
    file.persist(&manifest)
        .context("publishing LTO helper catalog")?;
    Ok(Built {
        path: destination,
        version: built.version,
    })
}
