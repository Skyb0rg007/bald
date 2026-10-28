//! Map adapter requests to the shared LTO code-generation cache namespace.
use crate::adapter::Request;
use bald_llvm_lto_core::cache::{namespace as codegen_namespace, CodegenOptions};
use std::path::{Path, PathBuf};

pub(crate) fn namespace(
    root: &Path,
    fingerprints: [[u8; 32]; 2],
    request: &Request<'_>,
) -> anyhow::Result<PathBuf> {
    let profile_root = request
        .options
        .profiles
        .as_deref()
        .map(|profile| bald_lto_profile::namespace(root, profile))
        .transpose()?;
    codegen_namespace(
        profile_root.as_deref().unwrap_or(root),
        fingerprints,
        CodegenOptions {
            optimize: request.optimize,
            codegen_level: request.options.codegen_level.unwrap_or(2),
            pic: request.pic,
            preserve_relocation_model: request.options.preserve_relocation_model,
            partitions: request.options.partitions.unwrap_or(1),
            llvm_args: request.llvm_args,
        },
    )
}

#[cfg(test)]
mod tests;
