use bald_llvm_lto_core::{Lib, Module};
use std::path::PathBuf;
use std::process::Command;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("bald-lto-metadata-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn plugin_metadata_does_not_require_embedded_codegen_support() {
    let config = std::env::var_os("LLVM_CONFIG").unwrap_or_else(|| "llvm-config".into());
    let query = |flag| {
        let output = Command::new(&config).arg(flag).output().ok()?;
        output.status.success().then(|| PathBuf::from(String::from_utf8_lossy(&output.stdout).trim()))
    };
    let Some((libdir, bindir)) = query("--libdir").zip(query("--bindir")) else {
        eprintln!("skipping: matching LLVM SDK unavailable for plugin metadata regression");
        return;
    };
    let Some(library) =
        ["libLTO.so", "libLTO.dylib", "LTO.dll"].into_iter().map(|name| libdir.join(name)).find(|path| path.is_file())
    else {
        eprintln!("skipping: matching libLTO unavailable for plugin metadata regression");
        return;
    };
    let scratch = Scratch::new();
    let source = scratch.0.join("metadata.c");
    let bitcode = scratch.0.join("metadata.bc");
    std::fs::write(&source, "int metadata_probe_symbol(void) { return 42; }\n").unwrap();
    let output = Command::new(bindir.join(format!("clang{}", std::env::consts::EXE_SUFFIX)))
        .args(["-flto", "-c"])
        .arg(&source)
        .arg("-o")
        .arg(&bitcode)
        .output()
        .expect("matching SDK clang can run");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));

    // An isolated package test leaves embedding disabled; workspace feature
    // unification can enable it. Ordinary backend access keeps that policy.
    let enabled = bald_lto_built::require_lto().is_ok();
    match Lib::open(&library) {
        Ok(_) => assert!(enabled),
        Err(error) => {
            assert!(!enabled, "{error}");
            assert!(error.to_string().contains("built without LTO support"), "{error}");
        }
    }
    let runtime = Lib::open_for_metadata(&library).unwrap();
    let bytes = std::fs::read(bitcode).unwrap();
    let module = Module::parse_metadata(&runtime, &bytes).unwrap();
    let metadata = module.metadata();
    assert!(
        metadata
            .symbols
            .iter()
            .any(|(name, _)| { name == b"metadata_probe_symbol" || name == b"_metadata_probe_symbol" })
    );
    assert!(!metadata.triple.is_empty());
    // Releasing libLTO and loading it again must not register its LLVM
    // options twice with a libLLVM that outlived it.
    drop(module);
    drop(runtime);
    let reopened = Lib::open_for_metadata(&library).unwrap();
    assert!(Module::parse_metadata(&reopened, &bytes).is_ok());
}
