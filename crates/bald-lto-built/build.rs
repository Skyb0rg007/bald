//! Compile Bald's own C++ code as part of a normal Cargo build.
//!
//! The helper only serves Wasm, PE and Mach-O LTO (ELF LTO loads the
//! compiler's plugin), so a machine without a shared LLVM development SDK and
//! C++ compiler still builds Bald, with a warning and no embedded helper;
//! naming one with `LLVM_CONFIG` (or a compiler with `CXX`) requires it.
use anyhow::{Context, Result};
use bald_lto_build_lib::options::Options;
use bald_lto_build_lib::{build, sdk, verify};
use std::path::{Path, PathBuf};

/// What to do without a helper, for every fallback's warning.
const WITHOUT: &str = "Bald is built without an embedded LTO helper; ELF LTO through the \
     compiler's plugin is unaffected, and Wasm, PE and Mach-O LTO need a helper installed with \
     `bald-lto-build` (see README) or the on-demand build from an LLVM with development files";

fn embed_none(out: &Path, library: Option<(&str, &str)>) -> Result<()> {
    let (version, library) = library.unwrap_or_default();
    std::fs::write(
        out.join("built.rs"),
        format!(
            "const VERSION: &str = {version:?};\nconst NAME: &str = \"\";\n\
             const LIBRARY: &str = {library:?};\nconst HELPER: &[u8] = &[];\n"
        ),
    )?;
    Ok(())
}

fn run() -> Result<()> {
    for name in ["LLVM_CONFIG", "CXX", "BALD_PE_LTO_SDK", "PATH"] {
        println!("cargo:rerun-if-env-changed={name}");
    }
    let sources = PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR").context("Cargo did not set CARGO_MANIFEST_DIR")?,
    )
    .join("../bald-llvm-lto/adapter");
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
    let out = PathBuf::from(std::env::var_os("OUT_DIR").context("Cargo did not set OUT_DIR")?);
    // The helper must be built for the machine running Bald, which a cross
    // build is not: embed none, leaving installed or --lto-adapter helpers.
    if std::env::var("HOST")? != std::env::var("TARGET")? {
        println!(
            "cargo:warning=cross build: no LLVM LTO helper embedded; build Bald natively on the target host to embed one"
        );
        return embed_none(&out, None);
    }
    // An explicit SDK or compiler must never silently fall back.
    let required = std::env::var_os("LLVM_CONFIG").is_some();
    let program = match sdk::find() {
        Ok(program) => program,
        Err(error) if !required => {
            println!("cargo:warning={error:#}. {WITHOUT}");
            return embed_none(&out, None);
        }
        Err(error) => return Err(error),
    };
    let required = required || std::env::var_os("CXX").is_some();
    let library = match sdk::library(&program) {
        Ok(library) => library,
        Err(error) if !required => {
            println!("cargo:warning={program:?} is unusable: {error:#}. {WITHOUT}");
            return embed_none(&out, None);
        }
        Err(error) => return Err(error),
    };
    println!("cargo:rerun-if-changed={}", library.display());
    for directory in ["--includedir", "--libdir"] {
        println!(
            "cargo:rerun-if-changed={}",
            sdk::query(&program, &[directory])?
        );
    }
    let library = library.to_str().context("SDK library path is not UTF-8")?;
    let options = Options {
        llvm_config: program.clone(),
        cxx: std::env::var_os("CXX"),
        output: None,
        install_dir: Some(out.clone()),
        sources: Some(sources),
        // A fallback reports the compiler's error in its warning instead.
        quiet: !required,
    };
    // Cargo runs this script in a dedicated process; LLVM globals stay here.
    let built = build::helper(&options, |path, version, bindir| {
        verify::check(path, version, bindir)?;
        verify::pair(path, Path::new(library))
    });
    let built = match built {
        Ok(built) => built,
        Err(error) if !required => {
            // Keep the SDK's libLTO as the default, so its helper (installed
            // or built on demand) still serves without an LLVM on PATH.
            let version = sdk::query(&program, &["--version"])?;
            let mut reason = format!("{error:#}").replace(['\n', '\r'], " ");
            if let Some((end, _)) = reason.char_indices().nth(600) {
                reason.truncate(end);
                reason.push_str("...");
            }
            println!(
                "cargo:warning=cannot build the LTO helper against {program:?} ({reason}); \
                 set LLVM_CONFIG or CXX to make this an error. {WITHOUT}"
            );
            return embed_none(&out, Some((&version, library)));
        }
        Err(error) => return Err(error),
    };
    let name = built
        .path
        .file_name()
        .context("helper has no filename")?
        .to_str()
        .context("helper filename is not UTF-8")?;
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
