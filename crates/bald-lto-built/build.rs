//! Compile Bald's own C++ code as part of a normal Cargo build.
use anyhow::{Context, Result, ensure};
use bald_lto_build::options::Options;
use bald_lto_build::{build, sdk, verify};
use std::path::PathBuf;

fn run() -> Result<()> {
    for name in ["LLVM_CONFIG", "CXX", "BALD_PE_LTO_SDK", "PATH"] {
        println!("cargo:rerun-if-env-changed={name}");
    }
    let sources = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../bald-llvm-lto/adapter");
    for name in [
        "main.cpp",
        "metadata.cpp",
        "abi.h",
        "native.h",
        "request.h",
        "selection.h",
    ] {
        println!("cargo:rerun-if-changed={}", sources.join(name).display());
    }
    ensure!(
        std::env::var("HOST")? == std::env::var("TARGET")?,
        "the LLVM helper must be built for the machine running Bald; build Bald natively on the target host"
    );
    let program = sdk::find()?;
    let library = sdk::library(&program)?;
    println!("cargo:rerun-if-changed={}", library.display());
    for directory in ["--includedir", "--libdir"] {
        println!(
            "cargo:rerun-if-changed={}",
            sdk::query(&program, &[directory])?
        );
    }
    let out = PathBuf::from(std::env::var_os("OUT_DIR").context("Cargo did not set OUT_DIR")?);
    let options = Options {
        llvm_config: program,
        cxx: std::env::var_os("CXX"),
        output: None,
        install_dir: Some(out.clone()),
    };
    // Cargo runs this script in a dedicated process; LLVM globals stay here.
    let built = build::helper(&options, |path, version, bindir| {
        verify::check(path, version, bindir)?;
        verify::pair(path, &library)
    })?;
    let name = built
        .path
        .file_name()
        .context("helper has no filename")?
        .to_str()
        .context("helper filename is not UTF-8")?;
    let library = library.to_str().context("SDK library path is not UTF-8")?;
    let source = format!(
        "const VERSION: &str = {:?};\nconst NAME: &str = {name:?};\n\
         const LIBRARY: &str = {library:?};\n\
         const HELPER: &[u8] = include_bytes!(concat!(env!(\"OUT_DIR\"), \"/{name}\"));\n",
        built.version,
    );
    std::fs::write(out.join("built.rs"), source)?;
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!(
            "error: cannot build Bald's LLVM LTO helper: {error:#}\n\n{}",
            sdk::prerequisites()
        );
        std::process::exit(1);
    }
}
