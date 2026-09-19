#![cfg(not(windows))]

//! ELF end-to-end tests: cross arch.

use bald_test_support_base::elf_core::*;
use bald_test_support_base::elf_libc::*;
use bald_test_support_base::elf_tools::readelf;
use bald_test_support_dynamic::elf_cross_dynamic::*;
use std::process::Command;

#[test]
fn cxx_exceptions_unwind_and_catch_native() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Native (x86-64) C++ exception handling through a full g++ -> bald link.
    if Command::new("g++")
        .arg("--version")
        .output()
        .map_or(true, |o| !o.status.success())
    {
        eprintln!("skipping: g++ not available");
        return;
    }
    let t = TestDir::new();
    let src = t.path("exc.cpp");
    std::fs::write(&src, EXC_CPP).unwrap();
    let exe = t.path("exc.out");
    let bdir = bald_as_ld(&t);
    let out = Command::new("g++")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O2", "-o"])
        .arg(&exe)
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "g++ -> bald link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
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
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    cross_cxx_exceptions(
        "aarch64-linux-gnu-",
        "qemu-aarch64-static",
        "/usr/aarch64-linux-gnu",
    );
}

#[test]
fn cross_dso_polymorphism_native() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    cross_dso_polymorphism("", "", "");
}

#[test]
fn cross_dso_polymorphism_aarch64() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    cross_dso_polymorphism(
        "aarch64-linux-gnu-",
        "qemu-aarch64-static",
        "/usr/aarch64-linux-gnu",
    );
}

#[test]
fn cross_dso_polymorphism_riscv64() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    cross_dso_polymorphism(
        "riscv64-linux-gnu-",
        "qemu-riscv64-static",
        "/usr/riscv64-linux-gnu",
    );
}

#[test]
fn interpose_intra_dso_call_native() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    interpose_intra_dso_call("", "", "");
}

#[test]
fn interpose_intra_dso_call_aarch64() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    interpose_intra_dso_call(
        "aarch64-linux-gnu-",
        "qemu-aarch64-static",
        "/usr/aarch64-linux-gnu",
    );
}

#[test]
fn interpose_intra_dso_call_riscv64() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    interpose_intra_dso_call(
        "riscv64-linux-gnu-",
        "qemu-riscv64-static",
        "/usr/riscv64-linux-gnu",
    );
}

/// Structural guard for the RELRO / `.preinit_array` ordering bug, runnable on
/// any host (no qemu, no cross toolchain). Under lazy binding `.got.plt` must
/// stay writable, i.e. outside PT_GNU_RELRO — but a `.preinit_array` ranked
/// after `.got.plt` stretches the RELRO run across it. The riscv64 crt happens
/// to emit a `.preinit_array` and so caught this at runtime; x86-64's does not,
/// so we force one here and assert the layout invariant directly.
#[test]
fn preinit_array_does_not_drag_got_plt_into_relro() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if Command::new("cc")
        .arg("--version")
        .output()
        .map_or(true, |o| !o.status.success())
        || Command::new(readelf())
            .arg("--version")
            .output()
            .map_or(true, |o| !o.status.success())
    {
        eprintln!("skipping: cc or readelf not available");
        return;
    }
    let t = TestDir::new();
    let src = t.path("pre.c");
    // A .preinit_array entry (so RELRO ordering is exercised) plus a libc call
    // (so a .got.plt exists at all). Linked -no-pie for lazy binding.
    std::fs::write(
        &src,
        "#include <stdio.h>\n\
         static void pre(void){}\n\
         __attribute__((section(\".preinit_array\"),used)) static void(*pp)(void)=pre;\n\
         int main(void){ printf(\"ok\\n\"); return 0; }\n",
    )
    .unwrap();
    let exe = t.path("pre.out");
    let bdir = bald_as_ld(&t);
    let out = Command::new("cc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-no-pie", "-o"])
        .arg(&exe)
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "cc -no-pie link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // .got.plt's address (readelf -S) must not fall inside PT_GNU_RELRO's
    // [VirtAddr, VirtAddr+MemSiz) (readelf -l).
    let sects = Command::new(readelf())
        .args(["-SW"])
        .arg(&exe)
        .output()
        .unwrap();
    let sects = String::from_utf8_lossy(&sects.stdout);
    let gotplt = sects
        .lines()
        .find(|l| l.contains(".got.plt"))
        .and_then(|l| {
            let c: Vec<&str> = l.split_whitespace().collect();
            let i = c.iter().position(|s| *s == ".got.plt")?;
            u64::from_str_radix(c.get(i + 2)?, 16).ok()
        })
        .expect("no .got.plt in output");

    let segs = Command::new(readelf())
        .args(["-lW"])
        .arg(&exe)
        .output()
        .unwrap();
    let segs = String::from_utf8_lossy(&segs.stdout);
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
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    nopie_dynamic_lazy_binding("", "", "");
}

#[test]
fn nopie_dynamic_lazy_binding_aarch64() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    nopie_dynamic_lazy_binding(
        "aarch64-linux-gnu-",
        "qemu-aarch64-static",
        "/usr/aarch64-linux-gnu",
    );
}

#[test]
fn nopie_dynamic_lazy_binding_riscv64() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    nopie_dynamic_lazy_binding(
        "riscv64-linux-gnu-",
        "qemu-riscv64-static",
        "/usr/riscv64-linux-gnu",
    );
}

#[test]
fn cxx_exceptions_unwind_and_catch_riscv64() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    cross_cxx_exceptions(
        "riscv64-linux-gnu-",
        "qemu-riscv64-static",
        "/usr/riscv64-linux-gnu",
    );
}
