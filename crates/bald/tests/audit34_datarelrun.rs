#![cfg(target_os = "linux")]
//! Round-34 DATARELRUN (round 16, strict criteria): pointer words in data,
//! read-only data, TLS images, init arrays and custom sections, linked by bald
//! in both personalities and by GNU ld 2.44 / LLD 23 and run, each word checked
//! against the address of its target taken independently at run time.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-datarelrun-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// A directory holding `ld.lld` (or `ld`) naming bald, for `gcc -B`.
fn driver_dir(dir: &Path, name: &str) -> PathBuf {
    let bin = dir.join(format!("bin-{name}"));
    std::fs::create_dir_all(&bin).unwrap();
    let link = bin.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    bin
}

fn run(cmd: &mut Command, what: &str) -> Output {
    let out = cmd.env("BALD_CACHE", "0").output().unwrap();
    assert!(
        out.status.success(),
        "{what} failed (status {:?}):\n{}{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr).lines().take(8).collect::<Vec<_>>().join("\n")
    );
    out
}

fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    path
}

/// Severity: wrong-output (run time; category A).
/// Reference: LLD 23 (and GNU ld 2.44, and bald's GNU personality): in a PIE
/// linked with `-z notext`, an absolute pointer word in a read-only section
/// (`.rodata`, from a `-fno-pic` object's `void *const tab[] = { l_data,
/// (void *)l_func }`) that names a shared library's symbol keeps a dynamic
/// relocation (LLD: symbolic `R_X86_64_64 l_data`) even when the symbol has a
/// copy relocation (here because `gcc -fPIE` code reads `l_data` PC-relatively)
/// or a canonical PLT entry (here because of a PC-relative data word
/// `.8byte l_func - .`). The loader then writes the run-time address into the
/// word, and `tab[0] == l_data`, `tab[1] == l_func` hold.
/// Repro: as below; bald as `ld.lld -pie -z notext` writes no dynamic
/// relocation at all for the two read-only words (the copy-relocated word in
/// writable `.data` does get `R_X86_64_RELATIVE`), so they keep the
/// link-time addresses (e.g. `0x4070` instead of `0x55..4070`): the program
/// prints `BAD BAD`, and calling through `tab[1]` would jump to an unmapped
/// address. The same happens in ld.lld mode on AArch64, s390x and ARM (seen
/// under qemu-user); ppc64le, RISC-V, LoongArch and i386 keep the record.
/// Offending code: the ld.lld-personality handling of read-only absolute
/// words naming a copy-relocated or canonical-PLT import under `-z notext`
/// (`GF_BASE_REL` words outside writable sections; cf.
/// `crates/bald-layout-dyn-inputs/src/relocations.rs` counting and the
/// RELATIVE emission in `crates/bald-output-dyn-relocs`).
#[test]
fn lld_pie_notext_readonly_word_naming_a_copied_import_is_relocated() {
    if !have("gcc") || !have("as") {
        println!("skipping: gcc/as not available");
        return;
    }
    let dir = scratch("notext-copy");
    write(&dir, "lib.c", "int l_data[4] = {1, 2, 3, 4};\nint l_func(void) { return 51; }\n");
    write(
        &dir,
        "main.c",
        r#"#include <stdio.h>
extern int l_data[];
int l_func(void);
extern void *const tab[2];
int main(void) {
  int d = tab[0] == (void *)l_data, f = tab[1] == (void *)l_func;
  printf("%s %s\n", d ? "OK" : "BAD", f ? "OK" : "BAD");
  if (f) printf("call %d\n", ((int (*)(void))tab[1])());
  return !(d && f);
}
"#,
    );
    write(&dir, "tab.c", "extern int l_data[];\nint l_func(void);\nvoid *const tab[2] = { l_data, (void *)l_func };\n");
    write(&dir, "pc.s", ".data\n.globl pc_func\npc_func: .8byte l_func - .\n.section .note.GNU-stack,\"\",@progbits\n");
    let bin = driver_dir(&dir, "ld.lld");
    let b = format!("-B{}", bin.display());
    run(Command::new("gcc").current_dir(&dir).args(["-O1", "-fPIC", "-c", "lib.c"]), "cc lib");
    run(Command::new("gcc").current_dir(&dir).args(["-O1", "-fPIE", "-c", "main.c"]), "cc main");
    run(Command::new("gcc").current_dir(&dir).args(["-O1", "-fno-pic", "-c", "tab.c"]), "cc tab");
    run(Command::new("as").current_dir(&dir).args(["pc.s", "-o", "pc.o"]), "as");
    run(
        Command::new("gcc").current_dir(&dir).args([b.as_str(), "-fuse-ld=lld", "-shared", "-o", "libx.so", "lib.o"]),
        "link lib",
    );
    run(
        Command::new("gcc").current_dir(&dir).args([
            b.as_str(),
            "-fuse-ld=lld",
            "-pie",
            "-Wl,-z,notext",
            "-o",
            "t",
            "main.o",
            "tab.o",
            "pc.o",
            "libx.so",
        ]),
        "link pie",
    );
    let out = Command::new(dir.join("t")).env("LD_LIBRARY_PATH", &dir).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.starts_with("OK OK") && stdout.contains("call 51"),
        "read-only pointer words in a -z notext PIE hold the wrong addresses \
         (LLD 23: `OK OK` / `call 51`): {stdout}{:?}",
        out.status
    );
}
