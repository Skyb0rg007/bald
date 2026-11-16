//! An `--incremental` PE or Mach-O ThinLTO link that names no cache keeps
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
fn incremental_pe_and_macho_thinlto_links_keep_a_cache() {
    let Some(helper) = native_helper(Path::new(env!("CARGO_BIN_EXE_bald"))) else {
        return;
    };
    let (bin, lib) = llvm_toolchain();
    for (target, output, format) in [
        ("--target=x86_64-pc-windows-msvc", "out.dll", &["-shared", "/nodefaultlib", "/noentry", "--lto-library"][..]),
        (
            "--target=arm64-apple-macos11",
            "out.dylib",
            &["-dylib", "-arch", "arm64", "-platform_version", "macos", "11.0", "11.0", "-lto_library"][..],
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
                .arg("--no-fork")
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
        let named = if output.ends_with("dll") { "/lldltocache:named" } else { "-cache_path_lto" };
        let extra: &[&str] =
            if output.ends_with("dll") { &["--incremental", named] } else { &["--incremental", named, "named"] };
        link(&format!("named-{output}"), extra);
        assert!(entries(&path("named")) >= 2, "{output}: the named cache is used");
        assert!(!path(&format!("named-{output}.bald-cache.thinlto")).exists(), "{output}: and no other");
    }
}
