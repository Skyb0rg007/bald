//! AArch64 ELF glibc and QEMU runtime tests.

use bald_test_support_base::cross::{Cross, gnu_and_qemu, link_glibc, run_glibc};
use bald_test_support_base::elf_core::output_ok;
use bald_test_support_elf::aarch64::A;
use std::process::Command;

/// Link real programs against the aarch64 glibc and run them.
///
/// Decoding a relocation back out of the image proves the field was written
/// the way the test expected; running the program proves the whole image
/// agrees — PLT and GOT shapes, TLS block placement and the TP offsets into
/// it, init/fini array ordering, and the segment permissions the loader
/// actually enforces. The dynamic half adds the loader's own view.
#[test]
fn glibc_programs_run_under_qemu() {
    let Some((gcc, qemu)) = gnu_and_qemu(
        "aarch64-linux-gnu-gcc",
        &["qemu-aarch64-static", "qemu-aarch64"],
    ) else {
        eprintln!("skipping: no aarch64 cross toolchain or qemu");
        return;
    };
    let t = A::new();
    let src = r#"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static __thread int counter = 41;
static __thread char scratch[64];
static int ctor_ran;
__attribute__((constructor)) static void ctor(void) { ctor_ran = 1; }
int main(int argc, char **argv) {
    counter += argc;
    strcpy(scratch, "tls");
    char *heap = malloc(4096);
    memset(heap, 'x', 4095);
    heap[4095] = 0;
    printf("ok counter=%d %s %zu ctor=%d %s\n", counter, scratch, strlen(heap), ctor_ran,
           argv[0] ? "argv" : "none");
    free(heap);
    return 0;
}
"#;
    let c = t.path("qemu.c");
    std::fs::write(&c, src).unwrap();
    let o = t.path("qemu.o");
    output_ok(
        Command::new(gcc)
            .args(["-O2", "-c"])
            .arg(&c)
            .arg("-o")
            .arg(&o),
        "cross compile",
    );
    let want = "ok counter=42 tls 4095 ctor=1 argv";

    let exe = t.path("qemu_static");
    link_glibc(gcc, &o, &exe, None);
    run_glibc(gcc, qemu, &exe, false, want);

    let dyn_exe = t.path("qemu_dynamic");
    link_glibc(gcc, &o, &dyn_exe, Some("/lib/ld-linux-aarch64.so.1"));
    run_glibc(gcc, qemu, &dyn_exe, true, want);
}

/// `.relr.dyn` describes word-aligned places only: packed pointers at odd
/// addresses must stay R_AARCH64_RELATIVE records or the loader relocates
/// the wrong bytes.
#[test]
fn relr_keeps_misaligned_relative_sites_in_rela_dyn() {
    let Some(t) = Cross::glibc(
        "aarch64-linux-gnu-",
        &["qemu-aarch64-static", "qemu-aarch64"],
        "/usr/aarch64-linux-gnu",
        false,
        "skipping: no aarch64 cross toolchain, sysroot or qemu",
    ) else {
        return;
    };
    t.write(
        "m.c",
        r#"
#include <stdio.h>
char arr[4096];
#pragma pack(push, 1)
struct U { char c; void *p; };
#pragma pack(pop)
struct U un[3] = {{1, &arr[0]}, {1, &arr[1]}, {1, &arr[2]}};
void *al[3] = {&arr[0], &arr[1], &arr[2]};
int main(void) {
    for (int i = 0; i < 3; i++)
        printf("%ld %ld\n", (long)((char *)un[i].p - arr), (long)((char *)al[i] - arr));
}
"#,
    );
    t.cc(&[
        "-O1",
        "-fPIE",
        "-pie",
        "-Wl,-z,pack-relative-relocs",
        "m.c",
        "-o",
        "m",
    ]);
    let relocations = t.dynamic_relocations("m", "R_AARCH64_RELATIVE");
    assert_eq!(relocations.len(), 3, "{relocations:?}");
    assert!(t.dynamic_tag("m", "RELR").is_some());
    t.expect("m", "0 0\n1 1\n2 2\n");
}
