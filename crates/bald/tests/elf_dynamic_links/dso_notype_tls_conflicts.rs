#![cfg(target_os = "linux")]
use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use std::process::Command;

#[test]
fn gnu_notype_dso_conflicts_with_native_tls_in_both_orders() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let plain = t.obj("plain.s", ".data\n.globl value\nvalue: .long 9\n", &[]);
    let dso = t.path("plain.so");
    output_ok(Command::new("ld").arg("-shared").arg(&plain).arg("-o").arg(&dso), "DSO");
    for binding in ["globl", "weak"] {
        let tls = t.obj("tls.s", &format!(".text\n.globl _start\n_start: ret\n.section .tdata,\"awT\",@progbits\n.{binding} value\n.type value,@tls_object\nvalue: .long 5\n"), &[]);
        for first in [false, true] {
            let inputs = if first { [&tls, &dso] } else { [&dso, &tls] };
            let result = Command::new(bald_bfd_executable())
                .args(["--no-fork", "-o"])
                .arg(t.path("out"))
                .args(inputs)
                .output()
                .unwrap();
            let error = String::from_utf8_lossy(&result.stderr);
            assert!(!result.status.success(), "{binding}, first={first}: {error}");
            assert!(error.contains("TLS definition") && error.contains("mismatches non-TLS"), "{error}");
        }
    }
}

#[test]
fn lld_whole_archive_refuses_dynamic_members_but_lazy_search_warns() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("lib.s", ".text\n.globl fun\nfun: ret\n", &[]);
    let dso = t.path("lib.so");
    output_ok(Command::new("ld").arg("-shared").arg(&object).arg("-o").arg(&dso), "DSO");
    let archive = t.path("lib.a");
    output_ok(Command::new("ar").arg("rcs").arg(&archive).arg(&dso), "archive");
    let lld = t.path("ld.lld");
    bald_test_support_lld::stage_elf_linker(bald_bfd_executable(), &lld).unwrap();
    for whole in [false, true] {
        let mut command = Command::new(&lld);
        command.args(["--no-fork", "-m", "elf_x86_64", "-shared", "-o"]).arg(t.path("out"));
        if whole {
            command.arg("--whole-archive");
        }
        let result = command.arg(&archive).output().unwrap();
        let error = String::from_utf8_lossy(&result.stderr);
        assert_eq!(result.status.success(), !whole, "{error}");
        assert!(error.contains(if whole { "not a relocatable" } else { "neither ET_REL" }), "{error}");
    }
    let untyped =
        Command::new(&lld).args(["--no-fork", "-shared", "-o"]).arg(t.path("untyped")).arg(&archive).output().unwrap();
    let error = String::from_utf8_lossy(&untyped.stderr);
    assert!(!untyped.status.success(), "{error}");
    assert!(error.contains("neither ET_REL") && error.contains("target emulation unknown"), "{error}");
    let typed = Command::new(&lld)
        .args(["--no-fork", "-shared", "-o"])
        .arg(t.path("typed"))
        .arg(&object)
        .arg(&archive)
        .output()
        .unwrap();
    let warning = String::from_utf8_lossy(&typed.stderr);
    assert!(typed.status.success() && warning.contains("neither ET_REL"), "{warning}");
    let image = std::fs::read(t.path("typed")).unwrap();
    assert_eq!(&image[..4], b"\x7fELF");
    assert_eq!(image[4], 2);
    assert_eq!(u16::from_le_bytes(image[16..18].try_into().unwrap()), 3);
    assert_eq!(u16::from_le_bytes(image[18..20].try_into().unwrap()), 62);
}
