#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use bald_test_support_base::bald_as;
use bald_test_support_base::elf_tools::available;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;
use std::process::Command;

fn cc(dir: &Path, name: &str, source: &str) {
    std::fs::write(dir.join(format!("{name}.c")), source).unwrap();
    let out = Command::new("clang")
        .args(["-c", "-O1", "-ffreestanding", "-fno-pic", "-fno-stack-protector"])
        .arg(format!("{name}.c"))
        .arg("-o")
        .arg(format!("{name}.o"))
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "clang {name}: {}", String::from_utf8_lossy(&out.stderr));
}

fn ar(dir: &Path, name: &str, members: &[&str]) {
    let out = Command::new("llvm-ar").arg("rcs").arg(name).args(members).current_dir(dir).output().unwrap();
    assert!(out.status.success(), "llvm-ar {name}");
}

fn clang_link_and_run(dir: &Path, linker: &Path, out: &str, args: &[&str]) -> String {
    let link = Command::new("clang")
        .env("BALD_CACHE", "0")
        .arg("-fuse-ld=lld")
        .arg(format!("--ld-path={}", linker.display()))
        .arg("-o")
        .arg(out)
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    if !link.status.success() {
        return format!("link failed: {}", String::from_utf8_lossy(&link.stderr));
    }
    let run = Command::new(dir.join(out)).output().unwrap();
    format!("rc={:?} {}", run.status.code(), String::from_utf8_lossy(&run.stdout))
}

/// LLD 23 walks `--undefined-glob` matches in global symbol-table insertion
/// order. `core.o` is extracted while `libcore.a` is read (for `main`'s
/// reference), and parsing it inserts its weak undefined `plugin_zlib` before
/// `libplugins.a` publishes its lazy `plugin_gzip`/`plugin_zlib`. So the glob
/// snapshot is `plugin_zlib, plugin_gzip`: `zlib.o` is extracted first and its
/// constructor registers first.
#[test]
fn lld_undefined_glob_keeps_weak_reference_insertion_of_a_member_extracted_while_reading() {
    if !available("clang") || !available("llvm-ar") {
        eprintln!("skipping: clang/llvm-ar missing");
        return;
    }
    let reference = reference_lld_path(Flavor::LdLld);
    if !reference.is_file() {
        eprintln!("skipping: no reference ld.lld");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    cc(
        dir,
        "core",
        "#include <stdio.h>\nextern void plugin_zlib(void) __attribute__((weak));\n\
         void core_init(void) { puts(plugin_zlib ? \"core: zlib plugin present\" : \"core: no zlib\"); }\n",
    );
    for plugin in ["gzip", "zlib"] {
        cc(
            dir,
            plugin,
            &format!(
                "#include <stdio.h>\n__attribute__((constructor)) static void reg(void) {{ puts(\"register {plugin}\"); }}\n\
                 void plugin_{plugin}(void) {{}}\n"
            ),
        );
    }
    cc(dir, "main", "extern void core_init(void);\nint main(void) { core_init(); return 0; }\n");
    ar(dir, "libcore.a", &["core.o"]);
    ar(dir, "libplugins.a", &["gzip.o", "zlib.o"]);
    let args = ["-no-pie", "main.o", "libcore.a", "libplugins.a", "-Wl,--undefined-glob=plugin_*"];
    let expected = clang_link_and_run(dir, &reference, "prog_ref", &args);
    assert_eq!(
        expected, "rc=Some(0) register zlib\nregister gzip\ncore: zlib plugin present\n",
        "LLD 23 output changed"
    );
    let bald_link = bald_as(&dir, "ld.lld");
    let actual = clang_link_and_run(dir, &bald_link, "prog_bald", &args);
    assert_eq!(actual, expected, "a weak reference read from an extracted member is inserted before later archives");
}
