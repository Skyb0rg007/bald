#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::process::Command;
use tempfile::TempDir;

#[test]
fn standalone_shim_unit_tests() {
    let dir = TempDir::new().unwrap();
    let binary = dir.path().join("shim-tests");
    let compiler = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let output = Command::new(compiler)
        .args(["--edition=2024", "--test", "-Dwarnings", "-o"])
        .arg(&binary)
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/shim/bald-wrapper.rs"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let output = Command::new(binary).output().unwrap();
    assert!(output.status.success(), "{output:?}");
}
