#![cfg(target_os = "linux")]
//! GNU ld sets an --as-needed library aside when only weak references use
//! it, but a kept library's DT_NEEDED entry for it loads it again from the
//! file the command line named, before any search path. Loaded as a
//! dependency, it binds the weak references, with no DT_NEEDED of its own.
use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use std::process::Command;

#[test]
fn a_set_aside_as_needed_library_needed_by_a_kept_one_binds_weak_references() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    std::fs::create_dir(t.path("hidden")).unwrap();
    let shared = |t: &TestDir, name: &str, object: &std::path::Path, needed: &[&str]| {
        output_ok(
            Command::new(bald_bfd_executable())
                .current_dir(t.dir.path())
                .args(["-flavor", "ld.bfd", "-shared", "-soname", name, "-o"])
                .arg(t.path(&format!("hidden/{name}")))
                .arg(object)
                .args(needed),
            "bald -shared",
        );
    };
    let one = t.obj("one.c", "int an1(void) { return 1; }\n", &["-fPIC"]);
    shared(&t, "liban1.so", &one, &[]);
    let two = t.obj("two.c", "int an1(void);\nint an2(void) { return an1(); }\n", &["-fPIC"]);
    shared(&t, "liban2.so", &two, &["hidden/liban1.so"]);
    // Exit with an2() plus an1() when the weak an1 is bound: 2, else 1.
    let main = t.obj(
        "m.s",
        ".text\n.weak an1\n.globl _start\n_start:\n  call an2\n  mov %eax, %ebx\n  mov $an1, %ecx\n  \
         test %ecx, %ecx\n  jz 1f\n  call *%rcx\n  add %eax, %ebx\n1:\n  mov %ebx, %edi\n  mov $60, %eax\n  syscall\n",
        &[],
    );
    let output = output_ok(
        Command::new(bald_bfd_executable())
            .env("BALD_CACHE", "0")
            .current_dir(t.dir.path())
            .args(["-flavor", "ld.bfd", "-dynamic-linker", "/lib64/ld-linux-x86-64.so.2", "-o", "out"])
            .arg(&main)
            .args(["--as-needed", "hidden/liban2.so", "hidden/liban1.so"]),
        "bald",
    );
    assert!(output.status.success());
    let dynamic = output_ok(Command::new("readelf").args(["-dW"]).arg(t.path("out")), "readelf");
    let dynamic = String::from_utf8_lossy(&dynamic.stdout);
    assert!(dynamic.contains("[liban2.so]") && !dynamic.contains("[liban1.so]"), "{dynamic}");
    let status = Command::new(t.path("out")).env("LD_LIBRARY_PATH", t.path("hidden")).status().unwrap();
    assert_eq!(status.code(), Some(2), "the weak an1 binds to the dependency's definition");
}
