fn main() {
    if std::env::var_os("CARGO_FEATURE_CLI").is_none() {
        return;
    }
    bald_lto_build::allocator::allocator_exports("bald-wasm-lto");
    compact_relocations();
}

fn compact_relocations() {
    println!("cargo:rerun-if-changed=build.rs");
    for name in ["RUSTC_LINKER", "PATH"] {
        println!("cargo:rerun-if-env-changed={name}");
    }
    let target = std::env::var("TARGET").unwrap_or_default();
    if !target.ends_with("-linux-gnu")
        || std::env::var("HOST").unwrap_or_default() != target
        || std::env::var("PROFILE").as_deref() != Ok("release")
        || std::env::var("CARGO_CFG_TARGET_FEATURE")
            .unwrap_or_default()
            .split(',')
            .any(|f| f == "crt-static")
    {
        return;
    }
    let out =
        std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("Cargo supplies OUT_DIR"));
    let source = out.join("relr-probe.c");
    let binary = out.join("relr-probe");
    if std::fs::write(&source, "int main(void); static int (*volatile entry)(void)=main; int main(void){return entry != main;}\n").is_err() {
        return;
    }
    let flag = "-Wl,-z,pack-relative-relocs";
    let result =
        std::process::Command::new(std::env::var("RUSTC_LINKER").unwrap_or_else(|_| "cc".into()))
            .args(["-fPIE", "-pie", flag])
            .arg(&source)
            .arg("-o")
            .arg(&binary)
            .output();
    let supported = result.is_ok_and(|r| r.status.success() && r.stderr.is_empty())
        && std::process::Command::new(&binary)
            .output()
            .is_ok_and(|r| r.status.success());
    if supported {
        // Same startup optimization as build-release.sh and the universal
        // frontend. Probe the native loader so older hosts keep their runtime.
        for name in ["bald-wasm", "bald-wasm-lto"] {
            println!("cargo:rustc-link-arg-bin={name}={flag}");
        }
    }
}
