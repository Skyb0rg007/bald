//! Extra cache namespace shared by native and Wasm compilation. LLVM's own
//! per-module key remains responsible for bitcode, resolutions, and imports.
use crate::adapter::Request;
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

pub(crate) fn namespace(
    root: &Path,
    fingerprints: [[u8; 32]; 2],
    request: &Request<'_>,
) -> Result<PathBuf> {
    let mut key = Vec::new();
    for fingerprint in fingerprints {
        key.extend_from_slice(&fingerprint);
    }
    key.extend_from_slice(&[
        request.optimize,
        request.options.codegen_level.unwrap_or(2),
        u8::from(request.pic),
    ]);
    // Worker count schedules independent ThinLTO modules; it does not change
    // their generated code. Partition count remains a code-generation input.
    key.extend_from_slice(&(request.options.partitions.unwrap_or(1) as u64).to_le_bytes());
    for arg in request.llvm_args {
        key.extend_from_slice(&(arg.len() as u64).to_le_bytes());
        key.extend_from_slice(arg.as_bytes());
    }
    let digest: String = bald_sha256::sha256(&key)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let path = root.join(format!("bald-{digest}"));
    std::fs::create_dir_all(&path)
        .with_context(|| format!("creating ThinLTO cache {}", path.display()))?;
    Ok(path)
}

#[cfg(test)]
#[path = "../tests/support/cache.rs"]
mod tests;
