#![cfg(target_os = "linux")]
//! Round-9 audit findings for RISC-V (riscv32/riscv64) ELF links in the GNU
//! and ld.lld personalities, compared with riscv64-linux-gnu-ld 2.44 and
//! LLD 23, run under qemu-user where a runtime check is needed.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::elf_tools::available;

fn tools(names: &[&str]) -> bool {
    for name in names {
        if !available(name) {
            eprintln!("skipping: {name} is not available");
            return false;
        }
    }
    true
}

fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("run {what}: {error}"));
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    out
}

/// bald invoked through a symlink called `name`, which picks the personality
/// (and, for a `<triple>-ld` name, the default emulation).
fn bald_as(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &link).expect("symlink bald");
    }
    link
}

fn bald(dir: &Path, personality: &str, args: &[&str]) -> Output {
    Command::new(bald_as(dir, personality))
        .env("BALD_CACHE", "0")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run bald")
}

/// Compile or assemble `source` (named `name`) with clang for `target`.
fn clang_object(dir: &Path, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let src = dir.join(name);
    std::fs::write(&src, source).expect("write source");
    let obj = src.with_extension("o");
    run_ok(Command::new("clang").args(flags).arg("-c").arg(&src).arg("-o").arg(&obj), "clang");
    obj
}

fn elf_class(path: &Path) -> u8 {
    std::fs::read(path).expect("read output")[4]
}

const RV32_EXIT: &str = "\
.globl _start
_start:
  li a0, 42
  li a7, 93
  ecall
";

/// An SDK-style bare-metal script that names its output format, as
/// NEORV32's `neorv32.ld` and similar RV32 MCU scripts do.
const RV32_FORMAT_SCRIPT: &str = "\
OUTPUT_FORMAT(\"elf32-littleriscv\")
OUTPUT_ARCH(riscv)
ENTRY(_start)
SECTIONS
{
  . = 0x10000;
  .text : { *(.text*) }
}
";

/// Severity: rejection. Input: real-script:RV32 SDK script with
/// `OUTPUT_FORMAT("elf32-littleriscv")` (NEORV32-style), linked by the
/// multilib `riscv64-*-ld` without `-m`.
///
/// GNU ld takes the output target from the script's `OUTPUT_FORMAT`: the
/// program name only supplies the *default* emulation (`elf64lriscv`), and
/// once the script names `elf32-littleriscv` the RV32 inputs match the output
/// target, so riscv64-linux-gnu-ld 2.44 (and 2.42) links an ELF32 image that
/// runs (exit 42 under qemu-riscv32). bald treats the `riscv64-linux-gnu-ld`
/// name as an explicit `-m elf64lriscv` and refuses "the -m emulation names
/// Riscv64, but the inputs are Riscv32", although no `-m` was given and the
/// script agrees with the inputs. (bald invoked as plain `ld` links the same
/// input; the x86-64 analogue `x86_64-linux-gnu-ld` + `OUTPUT_FORMAT(elf32-i386)`
/// is refused the same way.) Bare-metal projects that call the multilib
/// `riscv64-unknown-elf-ld` directly with such a script cannot link.
#[test]
fn gnu_triple_default_emulation_yields_to_script_output_format() {
    if !tools(&["clang"]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let obj = clang_object(dir.path(), "start.s", RV32_EXIT, &["--target=riscv32-unknown-elf", "-march=rv32imac"]);
    std::fs::write(dir.path().join("rv32.ld"), RV32_FORMAT_SCRIPT).expect("write script");
    let obj = obj.to_str().unwrap();

    let reference = Path::new("/opt/bald-test/binutils-2.44-riscv64-linux-gnu/bin/riscv64-linux-gnu-ld");
    if reference.is_file() {
        run_ok(Command::new(reference).current_dir(dir.path()).args(["-T", "rv32.ld", obj, "-o", "ref"]), "GNU ld");
        assert_eq!(elf_class(&dir.path().join("ref")), 1, "GNU ld writes an ELF32 image");
    }

    let out = bald(dir.path(), "riscv64-linux-gnu-ld", &["-T", "rv32.ld", obj, "-o", "bald"]);
    assert!(
        out.status.success(),
        "GNU ld links RV32 inputs under OUTPUT_FORMAT(\"elf32-littleriscv\") without -m; bald refused: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let image = dir.path().join("bald");
    assert_eq!(elf_class(&image), 1, "the output must be ELF32 as the script names");
    if available("qemu-riscv32-static") {
        let status = Command::new("qemu-riscv32-static").arg(&image).status().expect("run qemu");
        assert_eq!(status.code(), Some(42), "the RV32 image must run");
    }
}
