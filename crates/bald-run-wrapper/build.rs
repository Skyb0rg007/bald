//! Compile the `-run` LD_PRELOAD shim and hand its bytes to the crate.
//!
//! Rust 1.99 supports libc's variadic `execl` family. Compile the standalone
//! Rust shim with Cargo's rustc and target linker, without a C compiler.

use std::path::PathBuf;
use std::process::Command;

fn main() {
    let source = "shim/bald-wrapper.rs";
    println!("cargo:rerun-if-changed={source}");
    let out = PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("bald-wrapper.so");
    let target = std::env::var("TARGET").unwrap_or_default();
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        std::fs::write(&out, []).unwrap();
        return;
    }
    let mut rustc = Command::new(std::env::var_os("RUSTC").expect("Cargo provides RUSTC"));
    rustc
        .args([
            "--edition=2024",
            "--crate-type=cdylib",
            "-Copt-level=2",
            "-Cpanic=abort",
            // Optimize precompiled core too, removing its unused unwind
            // personality reference from this runtime-free shared library.
            "-Clto",
            // Reject unresolved symbols rather than failing in the loader.
            "-Clink-arg=-Wl,-z,defs",
            "--target",
        ])
        .arg(target)
        .arg(source)
        .arg("-o")
        .arg(out);
    if let Some(linker) = std::env::var_os("RUSTC_LINKER") {
        let mut flag = std::ffi::OsString::from("linker=");
        flag.push(linker);
        rustc.arg("-C").arg(flag);
    }
    assert!(
        rustc
            .status()
            .expect("cannot execute Cargo's rustc")
            .success(),
        "cannot build the Rust LD_PRELOAD shim"
    );
}
