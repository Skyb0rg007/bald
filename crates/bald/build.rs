//! Package-local dynamic runtime and compact-relocation policy.
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    bald_lto_build_lib::allocator::allocator_exports("bald");
    println!("cargo:rerun-if-changed=build.rs");
    for name in ["RUSTC_LINKER", "RUSTC", "PATH"] {
        println!("cargo:rerun-if-env-changed={name}");
    }
    let target = env::var("TARGET").unwrap_or_default();
    if target != "x86_64-unknown-linux-gnu"
        || env::var("HOST").unwrap_or_default() != target
        || env::var("PROFILE").unwrap_or_default() != "release"
    {
        return;
    }
    let driver = env::var("RUSTC_LINKER").unwrap_or_else(|_| "cc".into());
    let output = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo supplies OUT_DIR"));
    let source = output.join("runtime-probe.rs");
    fs::write(
        &source,
        "fn main() { std::panic::set_hook(Box::new(|_| {})); assert!(std::thread::spawn(|| std::panic::catch_unwind(|| panic!(\"probe\")).is_err()).join().unwrap()); }",
    )
    .expect("write runtime probe");
    let compact = "-Wl,-z,pack-relative-relocs";
    if probe(&source, &output, &driver, &[compact]) {
        println!("cargo:rustc-link-arg-bin=bald={compact}");
    }
    // A position-dependent executable has nothing for the loader to relocate.
    // As a PIE, the loader patched about 1.2 MB of pointer data (panic
    // locations, vtables, string tables) at every start: ~300 copy-on-write
    // faults and ~0.6 ms, a sixth of a small link. The objects stay PIC; only
    // the final link fixes the addresses.
    // A static C runtime links as a static PIE, which `-no-pie` would leave
    // asking for a dynamic loader it has no use for.
    let static_runtime = env::var("CARGO_CFG_TARGET_FEATURE").is_ok_and(|f| f.split(',').any(|f| f == "crt-static"));
    if !static_runtime && probe(&source, &output, &driver, &["-no-pie"]) {
        println!("cargo:rustc-link-arg-bin=bald=-no-pie");
    }
    // scripts/link-ordered.sh reads this list when it links the binary.
    println!("cargo:rerun-if-changed=symbol-order/{target}.txt");
}

fn probe(source: &Path, directory: &Path, driver: &str, flags: &[&str]) -> bool {
    let binary = directory.join("runtime-probe");
    let mut command = Command::new(env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()));
    command
        .arg(source)
        .args(["--crate-name", "bald_runtime_probe", "-C", "opt-level=1"])
        .arg("-C")
        .arg(format!("linker={driver}"))
        .arg("-o")
        .arg(&binary);
    for flag in flags {
        command.arg("-C").arg(format!("link-arg={flag}"));
    }
    command.output().is_ok_and(|result| result.status.success())
        && Command::new(binary).output().is_ok_and(|result| result.status.success())
}
