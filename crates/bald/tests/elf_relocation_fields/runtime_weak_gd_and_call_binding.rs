#![cfg(target_os = "linux")]

use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::{available, clang_object, read_at_va, readelf_stdout, sym_addr};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;
use std::process::{Command, Output};

const WEAK_TLS: &str = "extern __thread int hook __attribute__((weak)); int *get(void) { return &hook; }";

fn cold_link(image: &Path, objects: &[&Path], options: &[&str]) {
    cold_link_as(image, objects, options, "gnu");
}

fn cold_link_as(image: &Path, objects: &[&Path], options: &[&str], personality: &str) -> Output {
    output_ok(
        Command::new(bald_bfd_executable())
            .env("BALD_CACHE", "0")
            .args(["-flavor", bald_test_support_drivers::elf_flavor(personality)])
            .args(["--no-fork", "-e", "get"])
            .args(options)
            .args(objects)
            .arg("-o")
            .arg(image),
        "cold cross-target link",
    )
}

fn unrelated_library(t: &TestDir, target: &str) -> std::path::PathBuf {
    let object = clang_object(&t.path("unrelated.c"), "int unrelated = 17;", &[target]);
    let library = t.path("unrelated.so");
    output_ok(
        Command::new(reference_lld_path(Flavor::LdLld)).arg("-shared").arg(&object).arg("-o").arg(&library),
        "link unrelated library to supply a dynamic runtime",
    );
    library
}

#[test]
fn i386_runtime_weak_gd_relaxes_to_the_selected_binding() {
    if !available("clang") {
        eprintln!("skipping: clang required for i386 TLS objects");
        return;
    }
    let t = TestDir::new();
    // Only the resolver is defined at link time. A runtime library can still
    // provide hook. Explicit dynamic binding permits GD -> IE; a local
    // binding instead permits GD -> LE. Both forms remove the resolver call.
    let resolver = clang_object(
        &t.path("resolver.s"),
        ".text\n.globl ___tls_get_addr\n.type ___tls_get_addr,@function\n___tls_get_addr: ret\n",
        &["--target=i386-linux-gnu"],
    );
    let library = t.path("resolver.so");
    output_ok(
        Command::new(reference_lld_path(Flavor::LdLld)).arg("-shared").arg(&resolver).arg("-o").arg(&library),
        "link i386 resolver provider",
    );
    for indirect in [false, true] {
        let mut flags = vec!["--target=i386-linux-gnu", "-O1", "-fPIC", "-fno-asynchronous-unwind-tables"];
        if indirect {
            flags.push("-fno-plt");
        }
        let object = clang_object(&t.path("weak.c"), WEAK_TLS, &flags);
        for mode in ["-pie", "-no-pie"] {
            for threads in ["--threads=1", "--threads=4"] {
                for dynamic in [true, false] {
                    let image = t.path("image");
                    cold_link(
                        &image,
                        &[&object, &library],
                        &[
                            mode,
                            threads,
                            "--dynamic-linker=/runtime/loader",
                            "-z",
                            if dynamic { "dynamic-undefined-weak" } else { "nodynamic-undefined-weak" },
                        ],
                    );
                    let code = read_at_va(&image, sym_addr(&image, "get"), 32);
                    assert!(
                        code.windows(6).any(|w| w == [0x65, 0xa1, 0, 0, 0, 0]),
                        "{mode}/{threads}/{indirect}/{code:x?}"
                    );
                    let records = readelf_stdout(&["-rW"], &image);
                    assert!(!records.contains("R_386_TLS_DTPMOD32"), "{records}");
                    assert!(!records.contains("R_386_TLS_DTPOFF32"), "{records}");
                    assert_eq!(records.contains("R_386_TLS_TPOFF"), dynamic, "{records}");
                    assert!(!records.contains("___tls_get_addr"), "{records}");
                }
            }
        }
    }
}

#[test]
fn s390x_runtime_weak_gd_loads_the_loader_bound_tp_offset() {
    if !available("clang") {
        eprintln!("skipping: clang required for s390x TLS objects");
        return;
    }
    let t = TestDir::new();
    let library = unrelated_library(&t, "--target=s390x-linux-gnu");
    let object = clang_object(
        &t.path("weak.c"),
        WEAK_TLS,
        &["--target=s390x-linux-gnu", "-O1", "-fPIC", "-fno-asynchronous-unwind-tables"],
    );
    let input_relocations = readelf_stdout(&["-rW"], &object);
    let marker = input_relocations
        .lines()
        .find(|line| line.contains("R_390_TLS_GDCALL"))
        .expect("compiler must emit a GD call marker")
        .split_whitespace()
        .next()
        .unwrap();
    let marker = u64::from_str_radix(marker, 16).unwrap();
    for personality in ["gnu", "lld"] {
        for mode in ["-pie", "-no-pie"] {
            for threads in ["--threads=1", "--threads=4"] {
                for dynamic in [true, false] {
                    let image = t.path("image");
                    let linked = cold_link_as(
                        &image,
                        &[&object, &library],
                        &[
                            mode,
                            threads,
                            "--dynamic-linker=/runtime/loader",
                            "-z",
                            if dynamic { "dynamic-undefined-weak" } else { "nodynamic-undefined-weak" },
                        ],
                        personality,
                    );
                    if personality == "gnu" {
                        let option = if dynamic { "dynamic-undefined-weak" } else { "nodynamic-undefined-weak" };
                        let diagnostics = String::from_utf8_lossy(&linked.stderr);
                        assert!(diagnostics.contains(&format!("-z {option} ignored")), "{diagnostics}");
                    }
                    let code = read_at_va(&image, sym_addr(&image, "get") + marker, 6);
                    // GD -> IE must load the slot into r2; GD -> LE uses a NOP.
                    let expected = if dynamic || personality == "gnu" {
                        [0xe3, 0x22, 0xc0, 0, 0, 4]
                    } else {
                        [0xc0, 4, 0, 0, 0, 0]
                    };
                    assert_eq!(code, expected, "{mode}/{threads}/dynamic={dynamic}");
                    let records = readelf_stdout(&["-rW"], &image);
                    assert_eq!(records.contains("R_390_TLS_TPOFF"), dynamic || personality == "gnu", "{records}");
                }
            }
        }
    }
}

fn section_range(image: &Path, name: &str) -> std::ops::Range<u64> {
    let sections = readelf_stdout(&["-SW"], image);
    let columns: Vec<_> = sections
        .lines()
        .find(|line| line.split_whitespace().any(|column| column == name))
        .unwrap_or_else(|| panic!("missing {name}: {sections}"))
        .split_whitespace()
        .collect();
    let name = columns.iter().position(|column| *column == name).unwrap();
    let address = u64::from_str_radix(columns[name + 2], 16).unwrap();
    let size = u64::from_str_radix(columns[name + 4], 16).unwrap();
    address..address + size
}

// CALL relaxations may use C.JAL on RV32 or JAL on either width.
fn riscv_call_target(image: &Path, address: u64, width: u32) -> u64 {
    let half = u16::from_le_bytes(read_at_va(image, address, 2).try_into().unwrap());
    if half & 3 != 3 {
        assert_eq!(width, 32, "C.JAL is RV32-only");
        assert_eq!(half & 0xe003, 0x2001, "expected C.JAL, {half:#x}");
        let half = u32::from(half);
        let offset = ((half >> 12 & 1) << 11)
            | ((half >> 11 & 1) << 4)
            | ((half >> 9 & 3) << 8)
            | ((half >> 8 & 1) << 10)
            | ((half >> 7 & 1) << 6)
            | ((half >> 6 & 1) << 7)
            | ((half >> 3 & 7) << 1)
            | ((half >> 2 & 1) << 5);
        return address.wrapping_add_signed(((offset << 20) as i32 >> 20) as i64);
    }
    let high = u32::from_le_bytes(read_at_va(image, address, 4).try_into().unwrap());
    if high & 0x7f == 0x6f {
        let offset = ((high >> 31) << 20) | ((high >> 21 & 0x3ff) << 1) | ((high >> 20 & 1) << 11) | (high & 0xff000);
        return address.wrapping_add_signed(((offset << 11) as i32 >> 11) as i64);
    }
    assert_eq!(high & 0x7f, 0x17, "expected AUIPC, {high:#x}");
    let low = u32::from_le_bytes(read_at_va(image, address + 4, 4).try_into().unwrap());
    assert_eq!(low & 0x7f, 0x67, "expected JALR, {low:#x}");
    address.wrapping_add_signed((high & 0xfffff000) as i32 as i64).wrapping_add_signed((low as i32 >> 20) as i64)
}

#[test]
fn riscv_runtime_weak_calls_use_the_plt_and_keep_zero_symbol_values() {
    if !available("clang") {
        eprintln!("skipping: clang required for RISC-V objects");
        return;
    }
    let t = TestDir::new();
    for width in [32, 64] {
        let target = format!("--target=riscv{width}-linux-gnu");
        let library = unrelated_library(&t, &target);
        let object = clang_object(
            &t.path("weak.s"),
            ".option norvc\n.text\n.globl get\nget: call hook\n ret\n\
             .weak hook\n.type hook,@function\n",
            &[&target],
        );
        for personality in ["gnu", "lld"] {
            for mode in ["-pie", "-no-pie"] {
                for threads in ["--threads=1", "--threads=4"] {
                    for relax in ["--relax", "--no-relax"] {
                        for dynamic in [true, false] {
                            let image = t.path("image");
                            let linked = cold_link_as(
                                &image,
                                &[&object, &library],
                                &[
                                    mode,
                                    threads,
                                    relax,
                                    "--dynamic-linker=/runtime/loader",
                                    "-z",
                                    if dynamic { "dynamic-undefined-weak" } else { "nodynamic-undefined-weak" },
                                ],
                                personality,
                            );
                            if personality == "gnu" {
                                let option =
                                    if dynamic { "dynamic-undefined-weak" } else { "nodynamic-undefined-weak" };
                                let diagnostics = String::from_utf8_lossy(&linked.stderr);
                                assert!(diagnostics.contains(&format!("-z {option} ignored")), "{diagnostics}");
                            }
                            let address = sym_addr(&image, "get");
                            let target = riscv_call_target(&image, address, width);
                            let records = readelf_stdout(&["-rW"], &image);
                            if dynamic || personality == "gnu" {
                                assert!(
                                    section_range(&image, ".plt").contains(&target),
                                    "RV{width}/{mode}/{relax}/{threads}: call to {target:#x}"
                                );
                                assert!(records.contains("R_RISCV_JUMP_SLOT"), "{records}");
                                let symbols = readelf_stdout(&["--dyn-syms", "-W"], &image);
                                let hook = symbols
                                    .lines()
                                    .find(|line| line.split_whitespace().last() == Some("hook"))
                                    .unwrap();
                                assert_eq!(
                                    u64::from_str_radix(hook.split_whitespace().nth(1).unwrap(), 16).unwrap(),
                                    0,
                                    "a call must not give the weak symbol a canonical address: {symbols}"
                                );
                            } else {
                                // LLD settles the undefined weak CALL's PC-relative
                                // displacement to zero, so it branches to this call.
                                assert_eq!(target, address);
                                assert!(!records.contains("R_RISCV_JUMP_SLOT"), "{records}");
                                let symbols = readelf_stdout(&["-sW"], &image);
                                let hook = symbols
                                    .lines()
                                    .find(|line| line.split_whitespace().last() == Some("hook"))
                                    .unwrap();
                                let fields: Vec<_> = hook.split_whitespace().collect();
                                assert_eq!(u64::from_str_radix(fields[1], 16).unwrap(), 0);
                                assert_eq!(fields[4], "WEAK");
                                assert_eq!(fields[6], "UND");
                            }
                        }
                    }
                }
            }
        }
    }
}
