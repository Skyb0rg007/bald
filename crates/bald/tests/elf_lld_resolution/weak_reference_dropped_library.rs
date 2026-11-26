#![cfg(target_os = "linux")]
//! LLD binds a weak reference once: when `--as-needed` then drops the
//! library it bound to, the reference stays undefined.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::gnu_ld;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::process::Command;

#[test]
fn a_weak_reference_to_a_dropped_library_stays_undefined() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let a = t.obj("a.c", "int foo(void) { return 1; }\n", &["-fPIC"]);
    let b = t.obj("b.c", "int foo(void) { return 2; }\n", &["-fPIC"]);
    let map = t.path("b.map");
    std::fs::write(&map, "V1 { global: foo; };\n").unwrap();
    for (object, name, extra) in [(&a, "liba.so", None), (&b, "libb.so", Some(&map))] {
        let mut command = Command::new(bald_executable());
        command.env("BALD_CACHE", "0").args(["--personality=gnu", "-shared", "-soname", name]);
        if let Some(map) = extra {
            command.arg(format!("--version-script={}", map.display()));
        }
        output_ok(command.arg(object).arg("-o").arg(t.path(name)), "bald -shared");
    }
    let main = t.obj("m.s", ".globl _start\n.weak foo\n_start:\n  call foo@PLT\n  ret\n", &[]);
    let exe = t.path("main");
    output_ok(
        Command::new(bald_executable())
            .env("BALD_CACHE", "0")
            .current_dir(t.dir.path())
            .args(["--personality=lld", "-pie", "-dynamic-linker", "/lib64/ld-linux-x86-64.so.2"])
            .arg(&main)
            .args(["-L.", "--as-needed", "-la", "--no-as-needed", "-lb", "-o"])
            .arg(&exe),
        "bald --personality=lld",
    );
    let symbols = readelf_stdout(&["--dyn-syms", "-W"], &exe);
    let foo = symbols.lines().find(|line| line.contains(" foo")).unwrap_or_else(|| panic!("{symbols}"));
    assert!(foo.ends_with(" foo") && foo.contains(" UND "), "{symbols}");
    let versions = readelf_stdout(&["-VW"], &exe);
    assert!(!versions.contains("Name: V1"), "{versions}");
}

/// A weak data reference first bound to an `--as-needed` library that a
/// later one supersedes: LLD and bald's ld.lld leave it null in an
/// executable and bind it to the kept library in a PIE.
#[test]
fn a_weak_data_reference_after_a_dropped_provider_runs_alike() {
    if !elf_x86_64_host() || !gnu_ld().is_file() {
        eprintln!("skipping: needs GNU ld 2.44 on an x86-64 Linux ELF host");
        return;
    }
    let t = AsmLinks::new();
    let a = t.dso(&gnu_ld(), "libA", ".data\n.globl s0\ns0: .quad 30\n");
    let b = t.dso(&gnu_ld(), "libB", ".data\n.globl s0,bfn\ns0: .quad 50\nbfn: .quad 1\n");
    let main = t.obj(
        "main",
        ".weak s0\n.globl _start\n.text\n_start: mov ptr(%rip),%rax\nxor %edi,%edi\ntest %rax,%rax\njz 1f\n\
         mov (%rax),%rdi\n1: mov $60,%eax\nsyscall\n.data\nptr: .quad s0\n.quad bfn\n",
    );
    let rpath = t.path("").display().to_string();
    for pie in [false, true] {
        for linker in [reference_lld_path(Flavor::LdLld), t.bald("ld.lld")] {
            let flags = ["-dynamic-linker", "/lib64/ld-linux-x86-64.so.2", "-rpath", &rpath];
            let pie_flag: &[&str] = if pie { &["-pie"] } else { &[] };
            t.link_ok(&linker, &[&flags[..], pie_flag, &[&main, "--as-needed", &a, &b]].concat());
            assert_eq!(t.exit_code("out"), Some(if pie { 50 } else { 0 }), "pie={pie} {}", linker.display());
        }
    }
}
