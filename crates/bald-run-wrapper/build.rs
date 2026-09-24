//! Compile the `-run` LD_PRELOAD shim and hand its bytes to the crate.
//!
//! The shim must be a C shared object: it defines libc's variadic `execl`
//! family, which stable Rust cannot. A toolchain that can build a linker has a
//! C compiler, but a build without one (or a cross build with no target
//! compiler named) still succeeds: `-run` then reports the shim missing.

use std::path::PathBuf;
use std::process::Command;

fn main() {
    let source = "shim/bald-wrapper.c";
    println!("cargo:rerun-if-changed={source}");
    let out = PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("bald-wrapper.so");
    let target = std::env::var("TARGET").unwrap_or_default();
    let host = std::env::var("HOST").unwrap_or_default();
    let target_key = format!("CC_{}", target.replace('-', "_"));
    println!("cargo:rerun-if-env-changed={target_key}");
    println!("cargo:rerun-if-env-changed=CC");
    let compiler = std::env::var(&target_key).ok().or_else(|| {
        (target == host).then(|| std::env::var("CC").unwrap_or_else(|_| "cc".to_string()))
    });
    let built = std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux")
        && compiler.is_some_and(|cc| {
            Command::new(cc)
                .args(["-shared", "-fPIC", "-O2", "-o"])
                .arg(&out)
                .arg(source)
                .arg("-ldl")
                .status()
                .is_ok_and(|status| status.success())
        });
    if !built {
        std::fs::write(&out, []).unwrap();
    }
}
