//! An `--incremental` PE, Mach-O or WebAssembly ThinLTO link that names no cache keeps
//! one beside its relink cache; a named cache, or no `--incremental`, keeps
//! the link as it was.
use bald_test_support_lto::{helper::native_helper, llvm_toolchain};
use std::{path::Path, process::Command};

fn run(c: &mut Command) {
    let out = c.output().unwrap();
    assert!(out.status.success(), "{c:?}: {}", String::from_utf8_lossy(&out.stderr));
}

/// Files under `dir`, whose ThinLTO caches sit in a subdirectory per backend.
fn entries(dir: &Path) -> usize {
    std::fs::read_dir(dir).map_or(0, |found| {
        found.flatten().map(|entry| if entry.path().is_dir() { entries(&entry.path()) } else { 1 }).sum()
    })
}

#[test]
fn incremental_pe_macho_and_wasm_thinlto_links_keep_a_cache() {
    let Some(helper) = native_helper(Path::new(env!("CARGO_BIN_EXE_bald"))) else {
        return;
    };
    let (bin, lib) = llvm_toolchain();
    for (target, output, format) in [
        (
            "--target=x86_64-pc-windows-msvc",
            "out.dll",
            &["--no-fork", "-shared", "/nodefaultlib", "/noentry", "--lto-library"][..],
        ),
        (
            "--target=arm64-apple-macos11",
            "out.dylib",
            &["--no-fork", "-dylib", "-arch", "arm64", "-platform_version", "macos", "11.0", "11.0", "-lto_library"][..],
        ),
        (
            "--target=wasm32",
            "out.wasm", // `--wasm` comes first, and a WebAssembly link does not fork.
            &["--wasm", "--no-entry", "--export-all", "--lto-library"][..],
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let path = |name: &str| tmp.path().join(name);
        let export = if output.ends_with("dll") { "__declspec(dllexport)" } else { "" };
        let mut objects = Vec::new();
        for (name, source) in [
            ("a", format!("{export} int a(int x) {{ return x * 3 + 1; }}\n")),
            ("b", format!("int a(int);\n{export} int b(int x) {{ return a(x) + 2; }}\n")),
        ] {
            std::fs::write(path(&format!("{name}.c")), source).unwrap();
            run(Command::new(bin.join("clang"))
                .args([target, "-O2", "-flto=thin", "-c"])
                .arg(path(&format!("{name}.c")))
                .arg("-o")
                .arg(path(&format!("{name}.bc"))));
            objects.push(path(&format!("{name}.bc")));
        }
        let link = |out: &str, extra: &[&str]| {
            run(Command::new(env!("CARGO_BIN_EXE_bald"))
                .current_dir(tmp.path())
                .env_remove("BALD_CACHE")
                .env("BALD_LTO_ADAPTER", &helper)
                .args(format)
                .arg(&lib)
                .args(&objects)
                .args(extra)
                .arg("-o")
                .arg(out));
        };
        link(output, &["--incremental"]);
        let chosen = path(&format!("{output}.bald-cache.thinlto"));
        assert!(entries(&chosen) >= 2, "{output}: both modules are cached");
        link(&format!("plain-{output}"), &[]);
        assert!(!path(&format!("plain-{output}.bald-cache.thinlto")).exists(), "only --incremental keeps one");
        std::fs::create_dir(path("named")).unwrap();
        let extra: &[&str] = match output {
            "out.dll" => &["--incremental", "/lldltocache:named"],
            "out.dylib" => &["--incremental", "-cache_path_lto", "named"],
            _ => &["--incremental", "--thinlto-cache-dir=named"],
        };
        link(&format!("named-{output}"), extra);
        assert!(entries(&path("named")) >= 2, "{output}: the named cache is used");
        assert!(!path(&format!("named-{output}.bald-cache.thinlto")).exists(), "{output}: and no other");
    }
}

#[test]
fn an_unchanged_wasm_lto_relink_reuses_the_output_and_an_edit_links_in_full() {
    let Some(helper) = native_helper(Path::new(env!("CARGO_BIN_EXE_bald"))) else {
        return;
    };
    let (bin, lib) = llvm_toolchain();
    let tmp = tempfile::tempdir().unwrap();
    let path = |name: &str| tmp.path().join(name);
    let compile = |name: &str, source: &str| {
        std::fs::write(path(&format!("{name}.c")), source).unwrap();
        run(Command::new(bin.join("clang"))
            .args(["--target=wasm32", "-O2", "-flto=thin", "-c"])
            .arg(path(&format!("{name}.c")))
            .arg("-o")
            .arg(path(&format!("{name}.bc"))));
    };
    compile("a", "int a(int x) { return x * 3 + 1; }\n");
    compile("b", "int a(int);\nint b(int x) { return a(x) + 2; }\n");
    let link = |extra: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_bald"))
            .current_dir(tmp.path())
            .env_remove("BALD_CACHE")
            .env("BALD_LTO_ADAPTER", &helper)
            .args(["--wasm", "--no-entry", "--export-all", "--incremental", "--stats", "--lto-library"])
            .arg(&lib)
            .args(extra)
            .args([path("a.bc"), path("b.bc")])
            .arg("-o")
            .arg("out.wasm")
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        (stderr.contains("null-link"), std::fs::read(path("out.wasm")).unwrap(), stderr)
    };
    let (reused, first, _) = link(&[]);
    assert!(!reused);
    let (reused, _, stderr) = link(&[]);
    assert!(reused, "an unchanged Wasm LTO relink reuses the output: {stderr}");
    compile("a", "int a(int x) { return x * 5 + 1; }\n");
    let (reused, edited, _) = link(&[]);
    assert!(!reused && edited != first, "an edit links in full");
    assert!(link(&[]).0);
    // LLVM options can write files of their own.
    link(&["-mllvm", "-inline-threshold=100"]);
    assert!(!link(&["-mllvm", "-inline-threshold=100"]).0);
}
