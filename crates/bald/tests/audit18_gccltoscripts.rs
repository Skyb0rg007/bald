#![cfg(target_os = "linux")]
//! Round-18 audit: differential fuzzing of GCC LTO combined with GNU-mode
//! linker scripts, `--gc-sections`, section ordering and placement, against
//! GNU ld 2.44.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn have_gcc_lto() -> bool {
    let dir = std::env::temp_dir().join(format!("bald-audit18-probe-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    std::fs::write(dir.join("p.c"), "int main(void) { return 0; }\n").unwrap();
    let ok = Command::new("gcc")
        .args(["-flto", "-c", "p.c", "-o", "p.o"])
        .current_dir(&dir)
        .output()
        .is_ok_and(|out| out.status.success());
    let _ = std::fs::remove_dir_all(&dir);
    if !ok {
        eprintln!("skipping: gcc -flto unavailable");
    }
    ok
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit18-gccltoscripts-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("bin")).unwrap();
    std::os::unix::fs::symlink(bald_executable(), dir.join("bin/ld")).unwrap();
    dir
}

fn run(dir: &Path, program: &str) -> String {
    let out = Command::new(dir.join(program)).current_dir(dir).output().unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Severity: runtime. Input: compiler-generated (`gcc -flto -static
/// -rdynamic`, as a CMake-style build that always adds `-rdynamic` produces
/// for a static LTO executable; round-18 fuzzer seeds 5031 and 5054).
///
/// GNU ld tells the LTO plugin that an IR definition is visible from outside
/// (`LDPR_PREVAILING_DEF_IRONLY_EXP`) whenever `--export-dynamic` is on
/// (ld/plugin.c `is_visible_from_outside` tests `link_info.export_dynamic`,
/// not whether the output is dynamic), so GCC keeps every default-visibility
/// global even in a `-static` executable. A section registry whose entries
/// are reached only through `__start_tests`/`__stop_tests` therefore
/// survives: GNU ld 2.44 (and 2.42) print `test alpha`, `test beta`,
/// `2 tests`. bald resolves those definitions as IR-only in a static
/// executable (docs/compatibility.md claims GNU ld "keeps no LTO definition"
/// there), GCC drops both entries and the program prints `0 tests`. Without
/// `-flto` both linkers keep the entries.
/// Likely: crates/bald-lto-resolution (export-dynamic ignored when the output
/// has no `.dynsym`).
#[test]
fn static_export_dynamic_keeps_lto_definitions_like_gnu_ld() {
    if !have_gcc_lto() {
        return;
    }
    let dir = scratch("static-e");
    std::fs::write(
        dir.join("r.c"),
        "#include <stdio.h>\n\
         struct test { const char *name; };\n\
         extern const struct test __start_tests[] __attribute__((weak)), __stop_tests[] __attribute__((weak));\n\
         const struct test t_alpha __attribute__((section(\"tests\"))) = { \"alpha\" };\n\
         const struct test t_beta __attribute__((section(\"tests\"))) = { \"beta\" };\n\
         int main(void) {\n\
           int n = 0;\n\
           for (const struct test *t = __start_tests; t < __stop_tests; t++) printf(\"test %s\\n\", t->name), n++;\n\
           printf(\"%d tests\\n\", n);\n\
           return 0;\n\
         }\n",
    )
    .unwrap();
    let compile =
        Command::new("gcc").args(["-O2", "-flto", "-c", "r.c", "-o", "r.o"]).current_dir(&dir).output().unwrap();
    assert!(compile.status.success(), "gcc -c: {}", String::from_utf8_lossy(&compile.stderr));
    let link = Command::new("gcc")
        .arg(format!("-B{}", dir.join("bin").display()))
        .args(["-O2", "-flto", "-static", "-Wl,-E", "r.o", "-o", "r.out"])
        .env("BALD_CACHE", "0")
        .current_dir(&dir)
        .output()
        .unwrap();
    if !link.status.success() {
        let stderr = String::from_utf8_lossy(&link.stderr);
        if stderr.contains("cannot find -lc") {
            eprintln!("skipping: no static libc");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        panic!("bald static LTO link failed: {stderr}");
    }
    let stdout = run(&dir, "r.out");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        stdout, "test alpha\ntest beta\n2 tests\n",
        "GNU ld 2.44 reports the exported IR definitions as visible from outside under -static -E"
    );
}
