#![cfg(target_os = "linux")]
//! Round-9 audit of ppc64le/ppc64 (ELFv1), s390x and i386 in bald's GNU and
//! ld.lld personalities.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn have(tool: &str, probe: &[&str]) -> bool {
    Command::new(tool).args(probe).output().is_ok_and(|o| o.status.success())
}

fn run_ok(command: &mut Command, what: &str) -> String {
    let out = command.env("BALD_CACHE", "0").output().unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(out.status.success(), "{what}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A directory holding an `ld` symlink to bald, for `gcc -B`.
fn bald_dir(dir: &Path) -> PathBuf {
    let bin = dir.join("bald-bin");
    std::fs::create_dir_all(&bin).unwrap();
    let link = bin.join("ld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).expect("symlink bald");
    }
    bin
}

/// Go's 386 shared-mode TLS access, as `cmd/link` hands it to the external
/// linker for `-buildmode=c-shared`/`plugin`: `call` a PC thunk, then
/// `movl tlsg@GOTIE+GOTPC(%ecx), %ecx` (one field carrying both
/// `R_386_GOTPC` and `R_386_TLS_GOTIE`, in-place addend 2), then
/// `%gs:(%ecx)`.
const GO_386_TLS: &str = r#"	.section .tbss,"awT",@nobits
	.align 4
	.type tlsg,@object
tlsg:	.zero 4
	.size tlsg,4

	.text
	.type pc_thunk_cx,@function
pc_thunk_cx:
	movl (%esp), %ecx
	ret

	.globl get_slot
	.type get_slot,@function
get_slot:
	call pc_thunk_cx
	.byte 0x8b, 0x89
	.reloc ., R_386_GOTPC
	.reloc ., R_386_TLS_GOTIE, tlsg
	.long 2
	movl %gs:(%ecx), %eax
	ret
	.size get_slot,.-get_slot

	.globl set_slot
	.type set_slot,@function
set_slot:
	movl 4(%esp), %eax
	call pc_thunk_cx
	.byte 0x8b, 0x89
	.reloc ., R_386_GOTPC
	.reloc ., R_386_TLS_GOTIE, tlsg
	.long 2
	movl %eax, %gs:(%ecx)
	ret
	.size set_slot,.-set_slot
	.section .note.GNU-stack,"",@progbits
"#;

const GO_386_TLS_MAIN: &str = r#"#include <stdio.h>
#include <pthread.h>
int get_slot(void); void set_slot(int);
static void *th(void *a) { (void)a; set_slot(7); return (void *)(long)get_slot(); }
int main(void) {
    pthread_t t; void *r;
    set_slot(42);
    pthread_create(&t, 0, th, 0);
    pthread_join(t, &r);
    printf("%d %ld\n", get_slot(), (long)r);
    return 0;
}
"#;

/// Severity: rejection. Input: real-project:go (cgo, `GOARCH=386
/// go build -buildmode=c-shared -ldflags=-linkmode=external`).
///
/// For a 386 shared object Go's linker reaches its TLS slot `runtime.tlsg`
/// through the GOT with two relocations at one 32-bit field: `R_386_GOTPC`
/// (GOT + A - P) followed by `R_386_TLS_GOTIE` (the slot's GOT offset + A),
/// with in-place addend 2. As REL relocations at one offset, GNU ld 2.44
/// applies them in order, the second taking the first's result as its
/// addend, so the field becomes the slot's address relative to the PC thunk
/// and the library works (`go build` with gcc + GNU ld produces a c-shared
/// library whose exported functions run; this reduced form prints `42 7`).
/// bald refuses the `-shared` link: "TLS GOT relocation with a nonzero
/// symbol addend is not supported" (the same objects link as PIE or
/// position-dependent executables, where the access is relaxed to
/// local-exec), so no Go c-shared library or plugin can be built for 386
/// with bald.
#[test]
fn i386_gnu_shared_go_tls_gotie_with_stacked_gotpc_links() {
    if !have("gcc", &["-m32", "-print-file-name=libc.so"]) {
        eprintln!("skipping: gcc -m32 missing");
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let dir = dir.path();
    // -print-file-name can succeed even without the 32-bit development
    // headers. Compile the real driver before testing the linker.
    let main = dir.join("main.c");
    std::fs::write(&main, GO_386_TLS_MAIN).unwrap();
    if !Command::new("gcc")
        .args(["-m32", "-pthread", "-c"])
        .arg(&main)
        .arg("-o")
        .arg(dir.join("main.o"))
        .output()
        .is_ok_and(|out| out.status.success())
    {
        eprintln!("skipping: gcc -m32 cannot compile the libc/pthread headers");
        return;
    }
    let asm = dir.join("tls.s");
    std::fs::write(&asm, GO_386_TLS).unwrap();
    let obj = dir.join("tls.o");
    let assembled = Command::new("gcc").args(["-m32", "-c"]).arg(&asm).arg("-o").arg(&obj).output();
    if !assembled.is_ok_and(|o| o.status.success()) {
        eprintln!("skipping: gcc -m32 cannot assemble");
        return;
    }
    let lib = dir.join("libgotls.so");
    let link = Command::new(bald_executable())
        .env("BALD_CACHE", "0")
        .args(["-m", "elf_i386", "-shared"])
        .arg(&obj)
        .arg("-o")
        .arg(&lib)
        .output()
        .expect("run bald");
    assert!(
        link.status.success(),
        "bald -m elf_i386 -shared refuses Go's GOTPC+TLS_GOTIE field (GNU ld 2.44 links it): {}",
        String::from_utf8_lossy(&link.stderr)
    );
    let exe = dir.join("prog");
    let bin = bald_dir(dir);
    run_ok(
        Command::new("gcc")
            .arg(format!("-B{}/", bin.display()))
            .args(["-m32", "-pthread"])
            .arg(&main)
            .arg(&lib)
            .arg(format!("-Wl,-rpath,{}", dir.display()))
            .arg("-o")
            .arg(&exe),
        "gcc -m32",
    );
    let mut program = match std::env::var_os("BALD_TEST_I386_RUNNER") {
        Some(runner) => {
            let mut command = Command::new(runner);
            command.arg(&exe);
            command
        }
        None => Command::new(&exe),
    };
    let out = run_ok(&mut program, "program");
    assert_eq!(out.trim(), "42 7", "the library's thread-local slot is read and written per thread");
}
