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
    if probe(&source, &output, &driver, &["-no-pie"]) {
        println!("cargo:rustc-link-arg-bin=bald=-no-pie");
    }
    // A link runs a few MB of this binary's code, scattered across 60 MB:
    // each first touch of a 64 KiB stretch faults, about 400 times in a
    // small link. LLD places the functions scripts/symbol-order.py saw run
    // first and together, and orders the rest as before; a name the source
    // no longer has is skipped.
    let order = Path::new(&env::var_os("CARGO_MANIFEST_DIR").expect("Cargo supplies CARGO_MANIFEST_DIR"))
        .join("symbol-order")
        .join(format!("{target}.txt"));
    println!("cargo:rerun-if-changed={}", order.display());
    if order.is_file() {
        let flags = [format!("-Wl,--symbol-ordering-file={}", order.display()), "-Wl,--no-warn-symbol-ordering".into()];
        if probe(&source, &output, &driver, &flags.each_ref().map(String::as_str)) {
            for flag in flags {
                println!("cargo:rustc-link-arg-bin=bald={flag}");
            }
        }
    }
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
