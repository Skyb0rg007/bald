//! Build the LLVM adapter for the public linkers' default `lto` feature.
//! No SDK discovery or C++ compilation takes place with that feature disabled.
use anyhow::{Context, Result, ensure};
use bald_lto_build_lib::options::Options;
use bald_lto_build_lib::{build, sdk, verify};
use std::path::{Path, PathBuf};

fn run() -> Result<()> {
    for name in ["LLVM_CONFIG", "CXX", "BALD_PE_LTO_SDK", "PATH"] {
        println!("cargo:rerun-if-env-changed={name}");
    }
    let sources = PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR").context("Cargo did not set CARGO_MANIFEST_DIR")?,
    )
    .join("../bald-llvm-lto/adapter");
    for (name, _) in bald_lto_build_lib::sources::SOURCES {
        println!("cargo:rerun-if-changed={}", sources.join(name).display());
    }
    let out = PathBuf::from(std::env::var_os("OUT_DIR").context("Cargo did not set OUT_DIR")?);
    std::fs::write(
        out.join("sources.sha256"),
        bald_lto_build_lib::sources::fingerprint(),
    )?;
    if std::env::var_os("CARGO_FEATURE_LTO").is_none() {
        std::fs::write(
            out.join("built.rs"),
            "const VERSION: &str = \"\";\nconst NAME: &str = \"\";\n\
             const LIBRARY: &str = \"\";\nconst HELPER: &[u8] = &[];\n",
        )?;
        return Ok(());
    }
    ensure!(
        std::env::var("HOST")? == std::env::var("TARGET")?,
        "cross-compiling the LLVM LTO adapter is not supported; build Bald natively \
         on its host, or pass --no-default-features to build without LTO"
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
    let library = library.to_str().context("SDK library path is not UTF-8")?;
    let options = Options {
        llvm_config: program,
        cxx: std::env::var_os("CXX"),
        output: None,
        install_dir: Some(out.clone()),
        bundle_dir: None,
        sources: Some(sources),
        quiet: false,
    };
    // Cargo runs this script in a dedicated process; LLVM globals stay here.
    let built = build::helper(&options, |path, version, bindir| {
        verify::check(path, version, bindir)?;
        verify::pair(path, Path::new(library))
    })?;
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
        if error.is::<sdk::MissingSdk>() {
            eprintln!("error: {error}");
        } else {
            eprintln!("error: cannot build Bald's LLVM LTO helper: {error:#}");
        }
        eprintln!("\n{}", sdk::prerequisites());
        std::process::exit(1);
    }
}
