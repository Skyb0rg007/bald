//! Optional release helpers; exact runtime fingerprints avoid C++ ABI guesses.
use anyhow::{Context, Result, ensure};
use std::path::{Component, Path, PathBuf};

pub fn manifest() -> Result<PathBuf> {
    let executable = std::env::current_exe()?;
    let bin = executable.parent().context("missing linker directory")?;
    Ok(bin.join("../lib/bald/lto-helpers/helpers.json"))
}

fn digest(bytes: &[u8]) -> String {
    bald_sha256::sha256(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub fn sources_sha256() -> &'static str {
    include_str!(concat!(env!("OUT_DIR"), "/sources.sha256"))
}

/// The caller records probes and validates the helper ABI/runtime before use.
pub fn find(manifest: &Path, version: &str, runtime_image: &Path) -> Result<Option<PathBuf>> {
    if !manifest.try_exists()? {
        return Ok(None);
    }
    let catalog: serde_json::Value = serde_json::from_slice(&std::fs::read(manifest)?)
        .with_context(|| format!("reading LTO helper catalog {}", manifest.display()))?;
    ensure!(
        catalog["version"] == 1,
        "unsupported LTO helper catalog version"
    );
    let entries = catalog["helpers"]
        .as_array()
        .context("invalid LTO helper catalog entries")?;
    if !entries.iter().any(|entry| {
        entry["llvm_version"] == version && entry["sources_sha256"] == sources_sha256()
    }) {
        return Ok(None);
    }
    let hash = digest(&std::fs::read(runtime_image)?);
    let Some(entry) = entries.iter().find(|entry| {
        entry["llvm_version"] == version
            && entry["runtime_sha256"] == hash
            && entry["sources_sha256"] == sources_sha256()
    }) else {
        return Ok(None);
    };
    let helper = Path::new(
        entry["helper"]
            .as_str()
            .context("missing bundled helper path")?,
    );
    ensure!(
        !helper.as_os_str().is_empty()
            && helper
                .components()
                .all(|part| matches!(part, Component::Normal(_))),
        "bundled helper path must stay within its catalog"
    );
    let path = manifest
        .parent()
        .context("missing helper catalog directory")?
        .join(helper);
    let expected = entry["helper_sha256"]
        .as_str()
        .context("missing bundled helper SHA256")?;
    ensure!(
        digest(
            &std::fs::read(&path)
                .with_context(|| format!("reading bundled helper {}", path.display()))?
        ) == expected,
        "bundled helper SHA256 mismatch: {}",
        path.display()
    );
    Ok(Some(path))
}
