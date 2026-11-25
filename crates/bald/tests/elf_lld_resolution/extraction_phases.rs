#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;
use std::process::Command;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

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

fn link_and_run(dir: &Path, linker: &Path, out: &str, args: &[&str]) -> String {
    let link = Command::new(linker)
        .env("BALD_CACHE", "0")
        .args(["-static", "-o", out])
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

const SAY: &str = r#"
static inline void say(const char *s, unsigned long n) {
  long r;
  __asm__ volatile("syscall" : "=a"(r) : "a"(1), "D"(1), "S"(s), "d"(n) : "rcx", "r11", "memory");
}
"#;

/// LLD 23 handles the entry symbol before `--undefined-glob`: after reading the
/// inputs it extracts the archive member defining `--entry` (default `_start`),
/// and only then walks the symbol table for the glob patterns. So `crt0.o` is
/// loaded first and its weak `board_init` is the one that prevails; the program
/// prints "crt0 board_init".
#[test]
fn lld_entry_member_is_extracted_before_undefined_glob_matches() {
    if !have("clang") || !have("llvm-ar") {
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
    std::fs::write(dir.join("sys.h"), SAY).unwrap();
    cc(
        dir,
        "crt0",
        r#"#include "sys.h"
extern int main(void);
__attribute__((weak)) void board_init(void) { say("crt0 board_init\n", 16); }
void _start(void) {
  board_init();
  long code = main();
  __asm__ volatile("syscall" :: "a"(60), "D"(code));
  __builtin_unreachable();
}
"#,
    );
    cc(
        dir,
        "uart",
        r#"#include "sys.h"
__attribute__((weak)) void board_init(void) { say("uart board_init\n", 16); }
void driver_uart_probe(void) {}
"#,
    );
    cc(dir, "main", "int main(void) { return 0; }\n");
    ar(dir, "libcrt0.a", &["crt0.o"]);
    ar(dir, "libdrivers.a", &["uart.o"]);
    let args = ["main.o", "libcrt0.a", "libdrivers.a", "--undefined-glob=driver_*"];
    let expected = link_and_run(dir, &reference, "prog_ref", &args);
    assert_eq!(expected, "rc=Some(0) crt0 board_init\n", "LLD 23 output changed");
    let bald_link = dir.join("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &bald_link).unwrap();
    let actual = link_and_run(dir, &bald_link, "prog_bald", &args);
    assert_eq!(actual, expected, "the entry member must be extracted before --undefined-glob matches");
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
    if !have("clang") || !have("llvm-ar") {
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
    let bald_link = dir.join("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &bald_link).unwrap();
    let actual = clang_link_and_run(dir, &bald_link, "prog_bald", &args);
    assert_eq!(actual, expected, "a weak reference read from an extracted member is inserted before later archives");
}
