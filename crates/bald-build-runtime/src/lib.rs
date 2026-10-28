//! Build-time runtime probes shared by the standalone native executables.
#![forbid(unsafe_code)]
use std::env;
use std::path::PathBuf;
use std::process::Command;

/// Match the release launcher's compact-relocation policy only after the
/// native linker and loader prove they can run Rust threads and unwinding.
/// Cross builds, static runtimes and older hosts retain the ordinary format.
pub fn compact_relocations(binary: &str) {
    println!("cargo:rerun-if-changed=build.rs");
    for name in ["RUSTC_LINKER", "RUSTC", "PATH"] {
        println!("cargo:rerun-if-env-changed={name}");
    }
    let target = env::var("TARGET").unwrap_or_default();
    if !target.ends_with("-linux-gnu")
        || env::var("HOST").unwrap_or_default() != target
        || env::var("PROFILE").as_deref() != Ok("release")
        || env::var("CARGO_CFG_TARGET_FEATURE")
            .unwrap_or_default()
            .split(',')
            .any(|feature| feature == "crt-static")
    {
        return;
    }
    let output = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo supplies OUT_DIR"));
    let source = output.join("runtime-probe.rs");
    let probe = output.join("runtime-probe");
    if std::fs::write(&source, "fn main() { std::panic::set_hook(Box::new(|_| {})); assert!(std::thread::spawn(|| std::panic::catch_unwind(|| panic!(\"probe\")).is_err()).join().unwrap()); }\n").is_err() {
        return;
    }
    let flag = "-Wl,-z,pack-relative-relocs";
    let linked = Command::new(env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .arg(&source)
        .args([
            "--crate-name",
            "bald_runtime_probe",
            "-C",
            "opt-level=1",
            "-C",
        ])
        .arg(format!(
            "linker={}",
            env::var("RUSTC_LINKER").unwrap_or_else(|_| "cc".into())
        ))
        .arg("-C")
        .arg(format!("link-arg={flag}"))
        .arg("-o")
        .arg(&probe)
        .output();
    if linked.is_ok_and(|result| result.status.success() && result.stderr.is_empty())
        && Command::new(probe)
            .output()
            .is_ok_and(|result| result.status.success())
    {
        println!("cargo:rustc-link-arg-bin={binary}={flag}");
    }
}
