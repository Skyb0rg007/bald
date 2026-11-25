#![cfg(target_os = "linux")]
//! Round-11 sweep of GNU ld command-line options that real builds pass
//! (warning switches under `--fatal-warnings`, `--no-warn-mismatch`, ...),
//! comparing bald's GNU personality with GNU ld on x86-64 and the cross
//! arches.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::available;
use std::path::Path;
use std::process::{Command, Output};

/// Run bald's GNU personality for `triple` (a `<triple>-ld` symlink in `t`).
fn bald(t: &TestDir, triple: &str, args: &[&str]) -> Output {
    let linker = t.path(&format!("{triple}-ld"));
    if !linker.exists() {
        std::os::unix::fs::symlink(bald_executable(), &linker).unwrap();
    }
    Command::new(&linker).env("BALD_CACHE", "0").current_dir(t.dir.path()).args(args).output().expect("run bald")
}

/// Compile `source` (written to `name`) with `<triple>-gcc` and `flags`.
fn cc(t: &TestDir, triple: &str, name: &str, source: &str, flags: &[&str]) -> String {
    std::fs::write(t.path(name), source).unwrap();
    let object = format!("{name}.{triple}.o");
    let output = Command::new(format!("{triple}-gcc"))
        .current_dir(t.dir.path())
        .args(flags)
        .args(["-c", name, "-o", &object])
        .output()
        .expect("run gcc");
    assert!(output.status.success(), "{triple}-gcc failed:\n{}", String::from_utf8_lossy(&output.stderr));
    object
}

/// Severity: rejection. Input: compiler-generated (a data-only C file with a
/// table of pointers, compiled without `-fPIC` and linked into a shared
/// library with `--fatal-warnings`, as `-Werror` library builds on arm64 and
/// RISC-V distros do).
///
/// GNU ld reports text relocations by default only on x86 (its x86
/// emulations default `--warn-textrel` on: "creating DT_TEXTREL in a shared
/// object"); aarch64-linux-gnu-ld and riscv64-linux-gnu-ld 2.44 (and the
/// 2.42 arm, ppc64le and s390x linkers) link the same library silently, so
/// `--fatal-warnings` succeeds. bald's GNU personality turns the warning on
/// for every architecture (`bald-args-state` `finish_options`:
/// `warn_textrel.get_or_insert(!lld && notext != Some(true))`), prints
/// "creating a DT_TEXTREL in an output file" and, under `--fatal-warnings`,
/// fails the link that GNU ld accepts.
#[test]
fn default_textrel_warning_is_x86_only() {
    let t = TestDir::new();
    let source = "static int levels[4] = {1, 2, 3, 4};\n\
                  const int *const level_table[] = {&levels[0], &levels[2]};\n";
    let mut bad = Vec::new();
    for triple in ["aarch64-linux-gnu", "riscv64-linux-gnu"] {
        if !available(&format!("{triple}-gcc")) {
            eprintln!("skipping {triple}: no cross compiler");
            continue;
        }
        let object = cc(&t, triple, "table.c", source, &["-O2", "-fno-pic"]);
        let args = ["-shared", "--fatal-warnings", "-o", "libtable.so", object.as_str()];
        let reference = format!("/opt/bald-test/binutils-2.44-{triple}/bin/{triple}-ld");
        if Path::new(&reference).exists() {
            let output = Command::new(&reference).current_dir(t.dir.path()).args(args).output().unwrap();
            assert!(output.status.success(), "GNU {triple}-ld refused:\n{}", String::from_utf8_lossy(&output.stderr));
        }
        let output = bald(&t, triple, &args);
        if !output.status.success() {
            bad.push(format!("{triple}: {}", String::from_utf8_lossy(&output.stderr).trim()));
        }
    }
    assert!(bad.is_empty(), "bald refuses what GNU ld links silently:\n{}", bad.join("\n"));
}

/// Severity: rejection. Input: compiler-generated (a hard-float
/// `arm-linux-gnueabihf` program linked with an integer-only helper object
/// built `-mfloat-abi=softfp`, e.g. a prebuilt vendor/library object, with
/// `-Wl,--no-warn-mismatch` — the documented GNU switch for exactly this).
///
/// GNU ld (elf32-arm `elf32_arm_merge_private_bfd_data` reports "uses VFP
/// register arguments, ... does not" and returns false; `lang_check` only
/// makes that fatal while `warn_mismatch` is set) links the program under
/// `--no-warn-mismatch`, keeping the first input's flags (the same objects
/// with a `printf` main, linked by `arm-linux-gnueabihf-gcc
/// -Wl,--no-warn-mismatch`, print 96354 under qemu-arm). bald still refuses: "helper.o does not use VFP
/// register arguments and earlier inputs does; hard-float and soft-float
/// code cannot be linked together". The X19-5 repair honoured
/// `--no-warn-mismatch` for RISC-V float ABIs only
/// (`bald-elf-link-options`), ARM's check in `bald-arm-attributes` ignores
/// it. Reference: the system arm-linux-gnueabihf-ld 2.42 (2.44's elf32-arm
/// and ldlang code paths are the same).
#[test]
fn arm_no_warn_mismatch_links_mixed_vfp_abi_objects() {
    let triple = "arm-linux-gnueabihf";
    if !available(&format!("{triple}-gcc")) {
        eprintln!("skipping: no {triple}-gcc");
        return;
    }
    let t = TestDir::new();
    let helper = cc(
        &t,
        triple,
        "helper.c",
        "int checksum(const unsigned char *p, int n) { int s = 0; while (n--) s = s * 31 + *p++; return s; }\n",
        &["-O2", "-mfloat-abi=softfp"],
    );
    let main = cc(
        &t,
        triple,
        "main.c",
        "int checksum(const unsigned char *, int);\n\
         int value(void) { return checksum((const unsigned char *)\"abc\", 3); }\n\
         void _start(void) { for (;;) value(); }\n",
        &["-O2"],
    );
    let args = ["--no-warn-mismatch", "-o", "image", main.as_str(), helper.as_str()];
    let reference = format!("{triple}-ld");
    if available(&reference) {
        let output = Command::new(&reference).current_dir(t.dir.path()).args(args).output().unwrap();
        assert!(output.status.success(), "GNU ld refused:\n{}", String::from_utf8_lossy(&output.stderr));
    }
    let output = bald(&t, triple, &args);
    assert!(
        output.status.success(),
        "bald ignores --no-warn-mismatch for ARM VFP-ABI mismatches:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
