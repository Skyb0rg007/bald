//! Cache namespaces for the code-generation inputs shared by native and Wasm LTO.
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

pub struct CodegenOptions<'a> {
    pub optimize: u8,
    pub codegen_level: u8,
    pub pic: bool,
    pub preserve_relocation_model: bool,
    pub partitions: usize,
    pub llvm_args: &'a [String],
}

pub fn namespace(
    root: &Path,
    fingerprints: [[u8; 32]; 2],
    options: CodegenOptions<'_>,
) -> Result<PathBuf> {
    let mut key = Vec::new();
    for fingerprint in fingerprints {
        key.extend_from_slice(&fingerprint);
    }
    key.extend_from_slice(&[
        options.optimize,
        options.codegen_level,
        u8::from(options.pic),
        u8::from(options.preserve_relocation_model),
    ]);
    // Worker count schedules independent ThinLTO modules; it does not change
    // their generated code. Partition count remains a code-generation input.
    key.extend_from_slice(&(options.partitions as u64).to_le_bytes());
    for arg in options.llvm_args {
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
