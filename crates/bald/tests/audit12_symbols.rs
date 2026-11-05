#![cfg(target_os = "linux")]
//! Round-12 audit of ELF symbol resolution semantics (visibility, binding,
//! COMMON, type and TLS-ness merging, preemption, versioning) against GNU ld
//! 2.44 and LLD 23.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_lld::fuse_ld_lld;
use std::path::Path;
use std::process::{Command, Output};

/// Link `objects` with `cc` driving bald as `ld.lld` (from `dir`).
fn bald_lld_link(dir: &TestDir, args: &[&str], objects: &[&Path], out: &Path) -> Output {
    let bin = dir.path("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let lld = bin.join("ld.lld");
    if !lld.exists() {
        std::os::unix::fs::symlink(bald_executable(), &lld).unwrap();
    }
    Command::new("cc")
        .env("BALD_CACHE", "0")
        .arg(format!("-B{}/", bin.display()))
        .arg("-fuse-ld=lld")
        .args(args)
        .args(objects)
        .arg("-o")
        .arg(out)
        .output()
        .unwrap()
}

/// Severity: wrong-output. Input: compiler-generated (the classic
/// `extern int errno;` written instead of `#include <errno.h>`, compiled
/// non-PIC or as a gcc x86-64 PIE, against a library whose variable is
/// `__thread`).
/// Rule (LLD 23 `processAux`): an executable's direct (non-GOT, non-TLS)
/// reference to a shared library's symbol needs a copy relocation (for an
/// `STT_OBJECT`) or a canonical PLT entry (for an `STT_FUNC`); for an
/// `STT_TLS` symbol neither applies and LLD refuses the link ("relocation
/// R_X86_64_PC32 cannot be used against symbol 'tv'; recompile with -fPIC";
/// the same on AArch64/RISC-V/ARM/i386 with their absolute relocations).
/// GNU ld refuses it too ("TLS definition ... mismatches non-TLS reference"),
/// and bald's GNU personality does. Run as ld.lld, bald's
/// `bald-layout-dyn-imports` `classify_executable` only refuses untyped
/// (`STT_NOTYPE`) imports and gives the thread-local a canonical PLT entry
/// with an `R_X86_64_JUMP_SLOT tv`: the link succeeds and the program reads
/// the PLT stub's code bytes as the variable (with glibc's `errno` the
/// program silently returns garbage instead of failing to link).
#[test]
fn lld_direct_reference_to_shared_thread_local_is_refused() {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs an x86-64 ELF host");
        return;
    }
    let mut t = TestDir::new();
    let lib_obj = t.obj("tv.c", "__thread int tv = 7;\n", &["-fPIC"]);
    let lib = t.path("libtv.so");
    output_ok(Command::new("cc").arg("-shared").arg(&lib_obj).arg("-o").arg(&lib), "libtv.so");
    let main = t.obj("main.c", "extern int tv;\nint main(void) { return tv; }\n", &["-fno-pic"]);
    let reference = Command::new("cc")
        .args(fuse_ld_lld())
        .arg("-no-pie")
        .arg(&main)
        .arg(&lib)
        .arg("-o")
        .arg(t.path("ref"))
        .output()
        .unwrap();
    assert!(!reference.status.success(), "LLD 23 refuses the link");
    let out = t.path("out");
    let result = bald_lld_link(&t, &["-no-pie"], &[&main, &lib], &out);
    let relocs = if result.status.success() {
        String::from_utf8_lossy(&Command::new("readelf").arg("-rW").arg(&out).output().unwrap().stdout).into_owned()
    } else {
        String::new()
    };
    assert!(
        !result.status.success(),
        "LLD 23 refuses a non-PIC reference to a shared thread-local; bald linked it:\n{relocs}"
    );
    let valid = t.obj("tls-main.c", "extern __thread int tv;\nint main(void) { return tv; }\n", &["-fPIC"]);
    let reference = Command::new("cc")
        .args(fuse_ld_lld())
        .arg("-no-pie")
        .arg(&valid)
        .arg(&lib)
        .arg("-o")
        .arg(t.path("valid-ref"))
        .output()
        .unwrap();
    assert!(reference.status.success(), "LLD accepts a proper TLS access");
    let valid_out = t.path("valid-out");
    let result = bald_lld_link(&t, &["-no-pie"], &[&valid, &lib], &valid_out);
    assert!(result.status.success(), "bald accepts TLS relocations: {}", String::from_utf8_lossy(&result.stderr));
    assert_eq!(Command::new(&valid_out).status().unwrap().code(), Some(7));
}
