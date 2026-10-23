//! Cargo-built helper embedded in the binary, with LLVM kept external.
pub mod builtin;
pub mod bundle;

/// Selected by the public linker packages' default `lto` feature.
pub fn require_lto() -> anyhow::Result<()> {
    anyhow::ensure!(
        cfg!(feature = "lto"),
        "this Bald was built without LTO support; reinstall with the default `lto` feature"
    );
    Ok(())
}
