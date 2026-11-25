#![cfg(target_os = "linux")]
//! Round-8 audit findings for LoongArch64 ELF links (ld.lld personality),
//! compared with LLD 23.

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

/// bald invoked through a symlink called `name`, which picks the personality.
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

fn assemble(dir: &Path, name: &str, source: &str) -> PathBuf {
    let src = dir.join(name);
    std::fs::write(&src, source).expect("write source");
    let obj = src.with_extension("o");
    run_ok(
        Command::new("llvm-mc")
            .args(["-triple=loongarch64", "-mattr=+d", "-filetype=obj"])
            .arg(&src)
            .arg("-o")
            .arg(&obj),
        "llvm-mc",
    );
    obj
}

/// Rewrite an ELF64 file's `e_flags`.
fn set_e_flags(path: &Path, flags: u32) {
    let mut bytes = std::fs::read(path).expect("read ELF");
    bytes[48..52].copy_from_slice(&flags.to_le_bytes());
    std::fs::write(path, bytes).expect("write ELF");
}

const BLOB_USER: &str = "\
.text
.globl _start
_start:
  la.pcrel $a0, _binary_blob_bin_start
  la.pcrel $a1, _binary_blob_bin_end
  sub.d $a0, $a1, $a0
  li.w $a7, 94
  syscall 0
";

const LIBRARY_USER: &str = "\
.text
.globl _start
_start:
  bl lib_fn
  li.w $a7, 94
  syscall 0
";

const OLD_LIBRARY: &str = "\
.text
.globl lib_fn
.type lib_fn,@function
lib_fn:
  ret
";

/// Severity: rejection. Input: compiler-generated (an asset embedded with
/// `llvm-objcopy -I binary -O elf64-loongarch`, and a system library built
/// by binutils 2.38/2.39, the first upstream LoongArch toolchains, whose
/// outputs carry object ABI v0 in `e_flags`).
///
/// LLD 23 checks the object ABI version (and float ABI) of relocatable
/// objects only, and only of those that contain code: an objcopy'd binary
/// blob (`e_flags` 0, a lone `.data`) links into a LP64D program, and so does
/// any shared library whatever its `e_flags`. bald's ld.lld personality runs
/// its `OBJ-v1` check over every input object and every DSO, so both links
/// fail with "unsupported object file ABI version": the blob, and a program
/// against a `libfoo.so` whose `e_flags` is `0x3` (LP64D, OBJ-v0). GNU mode
/// links both, as LLD does.
#[test]
fn lld_object_abi_check_skips_dsos_and_objects_without_code() {
    if !tools(&["llvm-mc", "llvm-objcopy"]) {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path();
    let blob_user = assemble(dir, "blob_user.s", BLOB_USER);
    let library_user = assemble(dir, "library_user.s", LIBRARY_USER);
    let lib = assemble(dir, "lib.s", OLD_LIBRARY);
    std::fs::write(dir.join("blob.bin"), b"hello blob\n").expect("write blob");
    run_ok(
        Command::new("llvm-objcopy").current_dir(dir).args([
            "-I",
            "binary",
            "-O",
            "elf64-loongarch",
            "blob.bin",
            "blob.o",
        ]),
        "llvm-objcopy",
    );
    let built = bald(dir, "ld.lld", &["-shared", "-soname", "libold.so", lib.to_str().unwrap(), "-o", "libold.so"]);
    assert!(built.status.success(), "building the library failed: {}", String::from_utf8_lossy(&built.stderr));
    // What binutils 2.38/2.39 wrote: LP64D, object ABI v0.
    set_e_flags(&dir.join("libold.so"), 0x3);

    let with_blob = bald(dir, "ld.lld", &[blob_user.to_str().unwrap(), "blob.o", "-o", "with_blob"]);
    let against_old = bald(dir, "ld.lld", &[library_user.to_str().unwrap(), "libold.so", "-o", "against_old"]);
    assert!(
        with_blob.status.success(),
        "ld.lld refused an objcopy'd binary blob (no code, e_flags 0), which LLD 23 links: {}",
        String::from_utf8_lossy(&with_blob.stderr)
    );
    assert!(
        against_old.status.success(),
        "ld.lld refused a shared library with object ABI v0 e_flags, which LLD 23 links against: {}",
        String::from_utf8_lossy(&against_old.stderr)
    );
}
