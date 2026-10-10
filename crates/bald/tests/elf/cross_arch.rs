#![cfg(not(windows))]

//! ELF end-to-end tests: cross arch.

use bald_test_support_base::elf_core::{TestDir, output_ok, run};
use bald_test_support_base::elf_tools::{available, readelf, readelf_stdout};
use bald_test_support_dynamic::elf_cross_dynamic::{
    EXC_CPP, cross_cxx_exceptions, cross_dso_polymorphism, gc_keeps_definitions_dsos_reference,
    interpose_intra_dso_call, nopie_dynamic_lazy_binding,
    protected_function_pointer_in_writable_data,
};
use bald_test_support_elf::elf_harness::{driver, write_file, x86_64_host};

/// A scenario's (toolchain prefix, qemu, sysroot); empty for the host.
type Target = [&'static str; 3];

const NATIVE: Target = ["", "", ""];
const AARCH64: Target = [
    "aarch64-linux-gnu-",
    "qemu-aarch64-static",
    "/usr/aarch64-linux-gnu",
];
const RISCV64: Target = [
    "riscv64-linux-gnu-",
    "qemu-riscv64-static",
    "/usr/riscv64-linux-gnu",
];
const ARM: Target = [
    "arm-linux-gnueabihf-",
    "qemu-arm-static",
    "/usr/arm-linux-gnueabihf",
];
const S390X: Target = [
    "s390x-linux-gnu-",
    "qemu-s390x-static",
    "/usr/s390x-linux-gnu",
];
const SPARC64: Target = [
    "sparc64-linux-gnu-",
    "qemu-sparc64-static",
    "/usr/sparc64-linux-gnu",
];
const M68K: Target = ["m68k-linux-gnu-", "qemu-m68k-static", "/usr/m68k-linux-gnu"];
const SH4: Target = ["sh4-linux-gnu-", "qemu-sh4-static", "/usr/sh4-linux-gnu"];

fn on(target: Target, scenario: fn(&str, &str, &str)) {
    if !x86_64_host() {
        return;
    }
    let [prefix, qemu, sysroot] = target;
    scenario(prefix, qemu, sysroot);
}

#[test]
fn cxx_exceptions_unwind_and_catch_native() {
    if !x86_64_host() {
        return;
    }
    if !available("g++") {
        eprintln!("skipping: g++ not available");
        return;
    }
    let t = TestDir::new();
    let src = write_file(&t, "exc.cpp", EXC_CPP);
    let exe = t.path("exc.out");
    output_ok(
        driver(&t, "g++").args(["-O2", "-o"]).arg(&exe).arg(&src),
        "g++ -> bald link",
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "score=3\n");
    assert_eq!(
        res.status.code(),
        Some(0),
        "C++ exceptions should be caught, not terminate"
    );
}

#[test]
fn cxx_exceptions_unwind_and_catch_aarch64() {
    on(AARCH64, cross_cxx_exceptions);
}

#[test]
fn cross_dso_polymorphism_native() {
    on(NATIVE, cross_dso_polymorphism);
}

#[test]
fn cross_dso_polymorphism_aarch64() {
    on(AARCH64, cross_dso_polymorphism);
}

#[test]
fn cross_dso_polymorphism_riscv64() {
    on(RISCV64, cross_dso_polymorphism);
}

#[test]
fn interpose_intra_dso_call_native() {
    on(NATIVE, interpose_intra_dso_call);
}

#[test]
fn interpose_intra_dso_call_aarch64() {
    on(AARCH64, interpose_intra_dso_call);
}

#[test]
fn interpose_intra_dso_call_riscv64() {
    on(RISCV64, interpose_intra_dso_call);
}

/// Under lazy binding `.got.plt` must stay writable, outside PT_GNU_RELRO,
/// even when a `.preinit_array` is present (riscv64's crt has one; x86-64's
/// does not, so this test adds it).
#[test]
fn preinit_array_does_not_drag_got_plt_into_relro() {
    if !x86_64_host() {
        return;
    }
    if !available("cc") || !available(readelf()) {
        eprintln!("skipping: cc or readelf not available");
        return;
    }
    let t = TestDir::new();
    // A libc call so a .got.plt exists; -no-pie for lazy binding.
    let src = write_file(
        &t,
        "pre.c",
        "#include <stdio.h>\n\
         static void pre(void){}\n\
         __attribute__((section(\".preinit_array\"),used)) static void(*pp)(void)=pre;\n\
         int main(void){ printf(\"ok\\n\"); return 0; }\n",
    );
    let exe = t.path("pre.out");
    output_ok(
        driver(&t, "cc").args(["-no-pie", "-o"]).arg(&exe).arg(&src),
        "cc -no-pie link",
    );

    let gotplt = readelf_stdout(&["-SW"], &exe)
        .lines()
        .find(|l| l.contains(".got.plt"))
        .and_then(|l| {
            let c: Vec<&str> = l.split_whitespace().collect();
            let i = c.iter().position(|s| *s == ".got.plt")?;
            u64::from_str_radix(c.get(i + 2)?, 16).ok()
        })
        .expect("no .got.plt in output");

    let segs = readelf_stdout(&["-lW"], &exe);
    let relro = segs
        .lines()
        .find(|l| l.contains("GNU_RELRO"))
        .expect("no GNU_RELRO segment");
    let c: Vec<&str> = relro.split_whitespace().collect();
    // GNU_RELRO Offset VirtAddr PhysAddr FileSiz MemSiz Flg Align
    let vaddr = u64::from_str_radix(c[2].trim_start_matches("0x"), 16).unwrap();
    let memsz = u64::from_str_radix(c[5].trim_start_matches("0x"), 16).unwrap();
    assert!(
        gotplt < vaddr || gotplt >= vaddr + memsz,
        ".got.plt ({gotplt:#x}) is inside RELRO [{vaddr:#x}, {:#x}); lazy PLT writes would fault",
        vaddr + memsz
    );
}

#[test]
fn nopie_dynamic_lazy_binding_native() {
    on(NATIVE, nopie_dynamic_lazy_binding);
}

#[test]
fn nopie_dynamic_lazy_binding_aarch64() {
    on(AARCH64, nopie_dynamic_lazy_binding);
}

#[test]
fn nopie_dynamic_lazy_binding_riscv64() {
    on(RISCV64, nopie_dynamic_lazy_binding);
}

#[test]
fn cxx_exceptions_unwind_and_catch_riscv64() {
    on(RISCV64, cross_cxx_exceptions);
}

#[test]
fn gc_keeps_definitions_dsos_reference_native() {
    on(NATIVE, gc_keeps_definitions_dsos_reference);
}

#[test]
fn gc_keeps_definitions_dsos_reference_aarch64() {
    on(AARCH64, gc_keeps_definitions_dsos_reference);
}

#[test]
fn gc_keeps_definitions_dsos_reference_riscv64() {
    on(RISCV64, gc_keeps_definitions_dsos_reference);
}

#[test]
fn protected_function_pointer_in_writable_data_native() {
    on(NATIVE, protected_function_pointer_in_writable_data);
}

#[test]
fn protected_function_pointer_in_writable_data_aarch64() {
    on(AARCH64, protected_function_pointer_in_writable_data);
}

#[test]
fn protected_function_pointer_in_writable_data_riscv64() {
    on(RISCV64, protected_function_pointer_in_writable_data);
}

#[test]
fn protected_function_pointer_in_writable_data_other_targets() {
    for target in [ARM, S390X, SPARC64, M68K, SH4] {
        on(target, protected_function_pointer_in_writable_data);
    }
}
