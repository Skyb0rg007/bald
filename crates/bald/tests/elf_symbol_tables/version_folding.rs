#![cfg(not(windows))]

use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_elf::elf_script::system_ld;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;
use std::process::{Command, Output};

fn link(t: &TestDir, inputs: &[&Path], flags: &[&str]) -> Output {
    let mut command = Command::new(bald_bfd_executable());
    let flags = bald_test_support_lld::take_elf_flavor(&mut command, flags);
    command
        .env("BALD_CACHE", "0")
        .args(["--no-fork", "--threads=2"])
        .args(flags)
        .args(inputs)
        .arg("-o")
        .arg(t.path("out"))
        .output()
        .unwrap()
}

fn version_script(t: &TestDir) -> String {
    std::fs::write(t.path("v.map"), "V { global: foo; local: *; };\n").unwrap();
    format!("--version-script={}", t.path("v.map").display())
}

#[test]
fn version_folding_preserves_tls_type_conflicts() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble x86-64 ELF");
        return;
    }
    let mut t = TestDir::new();
    for tls_definition in [false, true] {
        for explicit_version in [false, true] {
            let provider = t.obj(
                "provider.s",
                &format!(
                    ".section {},\"{}\",@progbits\n.globl impl\n.type impl,@{}\n\
                     impl: .long 7\n.symver impl,foo@@V\n",
                    if tls_definition { ".tdata" } else { ".data" },
                    if tls_definition { "awT" } else { "aw" },
                    if tls_definition { "tls_object" } else { "object" },
                ),
                &[],
            );
            let reference = t.obj(
                "reference.s",
                &format!(
                    ".globl foo\n.type foo,@{}\n{}\n.data\n.quad foo\n",
                    if tls_definition { "object" } else { "tls_object" },
                    if explicit_version { ".symver foo,foo@V" } else { "" },
                ),
                &[],
            );
            for inputs in [[&reference, &provider], [&provider, &reference]] {
                let out = link(&t, &[inputs[0], inputs[1]], &["-shared", &version_script(&t)]);
                let error = String::from_utf8_lossy(&out.stderr);
                assert!(!out.status.success(), "accepted incompatible TLS types");
                assert!(error.contains("TLS") && error.contains("mismatch"), "{error}");
                assert!(error.contains("provider.s") || error.contains("provider.o"), "{error}");
                assert!(error.contains("reference.o"), "{error}");
            }
        }
    }
}

#[test]
fn matching_tls_versions_still_link() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble x86-64 ELF");
        return;
    }
    let mut t = TestDir::new();
    let script = version_script(&t);
    for version in ["@V", "@@V"] {
        // A distinct implementation name avoids GNU's duplicate self-alias rule.
        let definition = if version == "@@V" { "impl" } else { "foo" };
        let provider = t.obj(
            "provider.s",
            &format!(
                ".section .tdata,\"awT\",@progbits\n.globl {definition}\n.type {definition},@tls_object\n\
                 {definition}: .long 7\n.symver {definition},foo{version}\n"
            ),
            &[],
        );
        for explicit_version in [false, true] {
            let reference = t.obj(
                "reference.s",
                &format!(
                    ".globl foo\n.type foo,@tls_object\n{}\n.data\n.quad foo@dtpoff\n",
                    if explicit_version { ".symver foo,foo@V" } else { "" },
                ),
                &[],
            );
            for lld in [false, true] {
                let out = link(
                    &t,
                    &[&reference, &provider],
                    &["-flavor", if lld { "ld.lld" } else { "ld.bfd" }, "-shared", &script],
                );
                assert!(out.status.success(), "{out:?}");
                let symbols = readelf_stdout(&["--dyn-syms", "-W"], &t.path("out"));
                assert!(
                    symbols.lines().any(|line| line.contains(" TLS ") && line.ends_with(&format!(" foo{version}"))),
                    "{symbols}"
                );
            }
        }
    }
}

#[test]
fn default_tls_version_self_alias_follows_the_linker_dialect() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble x86-64 ELF");
        return;
    }
    let mut t = TestDir::new();
    let script = version_script(&t);
    let object = t.obj(
        "self.s",
        ".section .tdata,\"awT\",@progbits\n.globl foo\n.type foo,@tls_object\nfoo: .long 7\n.symver foo,foo@@V\n",
        &[],
    );
    for lld in [false, true] {
        let out = link(&t, &[&object], &["-flavor", if lld { "ld.lld" } else { "ld.bfd" }, "-shared", &script]);
        assert_eq!(out.status.success(), lld, "{out:?}");
        if !lld {
            assert!(String::from_utf8_lossy(&out.stderr).contains("multiple definition"), "{out:?}");
        }
        let reference = if lld { Some(reference_lld_path(Flavor::LdLld)) } else { system_ld().map(Into::into) };
        if let Some(reference) = reference {
            let out = Command::new(reference)
                .args(["-shared", &script])
                .arg(&object)
                .arg("-o")
                .arg(t.path("reference"))
                .output()
                .unwrap();
            assert_eq!(out.status.success(), lld, "{out:?}");
        }
    }
}

#[test]
fn losing_default_version_still_constrains_visibility() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble x86-64 ELF");
        return;
    }
    let mut t = TestDir::new();
    let plain = t.obj("plain.s", ".text\n.globl foo\n.type foo,@function\nfoo: ret\n", &[]);
    let script = version_script(&t);
    for visibility in ["hidden", "internal", "protected"] {
        let versioned = t.obj(
            "versioned.s",
            &format!(
                ".text\n.weak impl\n.{visibility} impl\n.type impl,@function\n\
                 impl: ret\n.symver impl,foo@@V\n"
            ),
            &[],
        );
        for inputs in [[&plain, &versioned], [&versioned, &plain]] {
            let out = link(&t, &[inputs[0], inputs[1]], &["-shared", &script]);
            assert!(out.status.success(), "{out:?}");
            let symbols = readelf_stdout(&["--dyn-syms", "-W"], &t.path("out"));
            let foo: Vec<_> = symbols
                .lines()
                .filter(|line| {
                    line.split_whitespace().last().is_some_and(|name| name == "foo" || name.starts_with("foo@"))
                })
                .collect();
            if visibility == "protected" {
                assert_eq!(foo.len(), 1, "{symbols}");
                assert!(foo[0].contains("PROTECTED"), "{symbols}");
            } else {
                assert!(foo.is_empty(), "{visibility}: {symbols}");
            }
        }
    }
}

#[test]
fn versioned_weak_definition_cannot_change_the_tls_model() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble x86-64 ELF");
        return;
    }
    let mut t = TestDir::new();
    let script = version_script(&t);
    for tls_winner in [false, true] {
        let mut object = |name: &str, symbol: &str, tls: bool, weak: bool| {
            t.obj(
                name,
                &format!(
                    ".section {},\"{}\",@progbits\n.{} {symbol}\n.type {symbol},@{}\n\
                     {symbol}: .long 7\n{}",
                    if tls { ".tdata" } else { ".data" },
                    if tls { "awT" } else { "aw" },
                    if weak { "weak" } else { "globl" },
                    if tls { "tls_object" } else { "object" },
                    if weak { ".symver impl,foo@@V\n" } else { "" },
                ),
                &[],
            )
        };
        let plain = object("plain.s", "foo", tls_winner, false);
        let versioned = object("versioned.s", "impl", !tls_winner, true);
        for inputs in [[&plain, &versioned], [&versioned, &plain]] {
            let out = link(&t, &[inputs[0], inputs[1]], &["-shared", &script]);
            let error = String::from_utf8_lossy(&out.stderr);
            assert!(!out.status.success(), "accepted conflicting definitions");
            assert!(error.contains("TLS") && error.contains("mismatch"), "{error}");
            assert!(error.contains("plain.o") && error.contains("versioned.o"), "{error}");
        }
    }
}

#[test]
fn absolute_defsym_overrides_default_version_export() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble x86-64 ELF");
        return;
    }
    let mut t = TestDir::new();
    let script = version_script(&t);
    for binding in ["globl", "weak"] {
        let versioned = t.obj(
            "versioned.s",
            &format!(".text\n.{binding} impl\n.type impl,@function\nimpl: ret\n.symver impl,foo@@V\n.section .note.GNU-stack,\"\",@progbits\n"),
            &[],
        );
        let out = link(&t, &[&versioned], &["-shared", &script, "--defsym=foo=123"]);
        assert!(out.status.success(), "{out:?}");
        let symbols = readelf_stdout(&["--dyn-syms", "-W"], &t.path("out"));
        let foo: Vec<_> = symbols
            .lines()
            .filter(|line| line.split_whitespace().last().is_some_and(|name| name == "foo" || name.starts_with("foo@")))
            .collect();
        assert_eq!(foo.len(), 1, "{symbols}");
        let columns: Vec<_> = foo[0].split_whitespace().collect();
        assert_eq!(u64::from_str_radix(columns[1], 16).unwrap(), 123, "{symbols}");
        assert_eq!(columns[6], "ABS", "{symbols}");
    }
    // Also check the runtime loader's ordinary, unversioned lookup.
    let probe = t.path("probe");
    std::fs::write(t.path("probe.c"), "#include <dlfcn.h>\n#include <stdint.h>\nint main(int argc,char **argv){void *h=dlopen(argv[1],RTLD_NOW);return !h || (uintptr_t)dlsym(h,\"foo\")!=123;}\n").unwrap();
    output_ok(Command::new("cc").arg(t.path("probe.c")).args(["-ldl", "-o"]).arg(&probe), "build dlopen probe");
    output_ok(Command::new(probe).arg(t.path("out")), "absolute symbol lookup");
}

#[test]
fn explicit_version_keeps_its_body_when_a_plain_definition_came_first() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble x86-64 ELF");
        return;
    }
    let mut t = TestDir::new();
    let plain = t.obj("plain.s", ".text\n.globl foo\n.type foo,@function\nfoo: mov $11,%eax\nret\n", &[]);
    let versioned = t.obj(
        "versioned.s",
        ".text\n.weak impl\n.type impl,@function\nimpl: mov $44,%eax\nret\n.symver impl,foo@@V\n",
        &[],
    );
    let main = t.obj(
        "main.s",
        ".text\n.symver requested,foo@V\n.globl _start\n_start:\n\
         call requested\n cmp $44,%eax\n jne 1f\n call foo\n cmp $11,%eax\n jne 1f\n\
         xor %edi,%edi\n jmp 2f\n1: mov $1,%edi\n2: mov $60,%eax\n syscall\n",
        &[],
    );
    let out = link(&t, &[&main, &plain, &versioned], &["-static"]);
    assert!(out.status.success(), "{out:?}");
    output_ok(&mut Command::new(t.path("out")), "explicit version binding");
}

#[test]
fn multiple_version_dependencies_emit_complete_reversed_auxiliary_chains() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("versions.s", ".text\n.globl foo\n.type foo,@function\nfoo: ret\n", &[]);
    let script = t.path("versions.map");
    std::fs::write(&script, "V1 {}; V2 {}; V3 { foo; } V2 V1;").unwrap();
    let flag = format!("--version-script={}", script.display());
    let out = link(&t, &[&object], &["-shared", &flag]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let versions = readelf_stdout(&["-VW"], &t.path("out"));
    let child = versions.split("Name: V3").nth(1).unwrap();
    assert!(child.contains("Parent 1: V1"), "{versions}");
    assert!(child.contains("Parent 2: V2"), "{versions}");
    assert!(!versions.contains("Warning"), "{versions}");
}
