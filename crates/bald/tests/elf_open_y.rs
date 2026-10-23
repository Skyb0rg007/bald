#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::{clang_object, read_at_va, readelf_stdout, sym_addr};
use bald_test_support_base::fs::make_file_link;
use bald_test_support_elf::elf_script::system_ld;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn lld_driver(t: &TestDir) -> PathBuf {
    let driver = t.path("ld.lld");
    make_file_link(bald_executable(), &driver).unwrap();
    driver
}

fn link(driver: &Path, image: &Path, objects: &[&Path], flags: &[&str]) -> Output {
    Command::new(driver)
        .env("BALD_CACHE", "off")
        .args(["-e", "_start"])
        .args(flags)
        .args(objects)
        .arg("-o")
        .arg(image)
        .output()
        .unwrap()
}

#[test]
fn narrow_absolute_fields_in_pic_follow_the_selected_driver() {
    let Some(gnu) = system_ld() else {
        eprintln!("skipping: GNU ld required for narrow-field comparison");
        return;
    };
    let t = TestDir::new();
    let lld = lld_driver(&t);
    let bald = bald_executable();
    let reference_lld = reference_lld_path(Flavor::LdLld);
    let absolute = clang_object(&t.path("absolute.s"), ".globl value\n.set value,17\n", &[]);
    for (kind, width) in [("R_X86_64_8", 1), ("R_X86_64_16", 2)] {
        for local in [false, true] {
            let object = clang_object(
                &t.path("field.s"),
                &format!(
                    ".text\n.globl _start\n_start: ret\n{}\n.data\n.globl field\nfield:\n.reloc field,{kind},value\n.zero {width}\n",
                    if local {
                        ".local value\n.set value,17"
                    } else {
                        ".hidden value"
                    }
                ),
                &[],
            );
            let inputs: Vec<&Path> = if local {
                vec![&object]
            } else {
                vec![&object, &absolute]
            };
            for mode in ["-pie", "-shared", "-no-pie", "-r"] {
                for (driver, reference, is_lld) in [
                    (bald.as_path(), Path::new(gnu), false),
                    (lld.as_path(), reference_lld.as_path(), true),
                ] {
                    let expected = is_lld || matches!(mode, "-no-pie" | "-r");
                    let oracle = link(reference, &t.path("reference"), &inputs, &[mode]);
                    assert_eq!(
                        oracle.status.success(),
                        expected,
                        "{kind}/{mode}: {oracle:?}"
                    );
                    let image = t.path("image");
                    let result = link(driver, &image, &inputs, &[mode]);
                    assert_eq!(
                        result.status.success(),
                        expected,
                        "{kind}/{mode}/lld={is_lld}: {result:?}"
                    );
                    if expected && mode != "-r" {
                        let bytes = read_at_va(&image, sym_addr(&image, "field"), width);
                        assert_eq!(bytes[0], 17);
                        assert!(bytes[1..].iter().all(|&b| b == 0));
                    } else if !expected {
                        assert!(String::from_utf8_lossy(&result.stderr).contains(kind));
                    }
                }
            }
        }
    }
}

#[test]
fn lld_interpreter_alone_does_not_bind_undefined_weak_references() {
    let t = TestDir::new();
    let lld = lld_driver(&t);
    let provider = clang_object(
        &t.path("dummy.s"),
        ".data\n.globl dummy\ndummy: .quad 7\n",
        &[],
    );
    let library = t.path("dummy.so");
    let reference = reference_lld_path(Flavor::LdLld);
    let result = link(&reference, &library, &[&provider], &["-shared"]);
    assert!(result.status.success(), "{result:?}");
    for (name, body, immediate) in [
        ("immediate", "mov $w,%eax\n", true),
        ("got", "mov w@GOTPCREL(%rip),%rax\n", false),
        ("word", "mov word(%rip),%rax\nsub $7,%rax\n", false),
    ] {
        let object = clang_object(
            &t.path("weak.s"),
            &format!(
                ".text\n.globl _start\n.weak w\n_start:\n{body}xor %edi,%edi\ntest %rax,%rax\nsetne %dil\nmov $60,%eax\nsyscall\n.data\nword: .quad w+7\n"
            ),
            &[],
        );
        for offered in [false, true] {
            let inputs: Vec<&Path> = if offered {
                vec![&object, &library]
            } else {
                vec![&object]
            };
            for mode in ["-pie", "-shared"] {
                let flags = [
                    mode,
                    "--as-needed",
                    "--dynamic-linker=/lib64/ld-linux-x86-64.so.2",
                ];
                let bound = offered || mode == "-shared";
                for driver in [lld.as_path(), reference.as_path()] {
                    let image = t.path("image");
                    let result = link(driver, &image, &inputs, &flags);
                    assert_eq!(
                        result.status.success(),
                        !(immediate && bound),
                        "{name}/{mode}/{offered}: {result:?}"
                    );
                    if !result.status.success() {
                        continue;
                    }
                    let symbols = readelf_stdout(&["--dyn-syms", "-W"], &image);
                    assert_eq!(
                        symbols.lines().any(|line| line.trim_end().ends_with(" w")),
                        bound,
                        "{symbols}"
                    );
                    let relocations = readelf_stdout(&["-rW"], &image);
                    assert_eq!(
                        relocations.lines().any(|line| line.contains(" w ")),
                        bound,
                        "{relocations}"
                    );
                    if !bound && Path::new("/lib64/ld-linux-x86-64.so.2").exists() {
                        assert!(Command::new(&image).status().unwrap().success(), "{name}");
                    }
                }
            }
        }
    }
}

#[test]
fn explicit_weak_binding_policy_still_overrides_the_lld_default() {
    let t = TestDir::new();
    let driver = lld_driver(&t);
    let object = clang_object(
        &t.path("weak.s"),
        ".text\n.globl _start\n.weak w\n_start: mov w@GOTPCREL(%rip),%rax\nret\n",
        &[],
    );
    for (policy, bound) in [
        ("dynamic-undefined-weak", true),
        ("nodynamic-undefined-weak", false),
    ] {
        let image = t.path("image");
        output_ok(
            Command::new(&driver)
                .env("BALD_CACHE", "off")
                .args([
                    "-pie",
                    "--dynamic-linker=/lib64/ld-linux-x86-64.so.2",
                    "-z",
                    policy,
                ])
                .arg(&object)
                .arg("-o")
                .arg(&image),
            "link explicit weak policy",
        );
        let symbols = readelf_stdout(&["--dyn-syms", "-W"], &image);
        assert_eq!(
            symbols.lines().any(|line| line.trim_end().ends_with(" w")),
            bound,
            "{symbols}"
        );
    }
}

#[test]
fn interpreter_only_weak_words_match_lld_across_elf_targets() {
    let t = TestDir::new();
    let driver = lld_driver(&t);
    let reference = reference_lld_path(Flavor::LdLld);
    for (target, directive, width) in [
        ("aarch64-linux-gnu", ".quad", 8),
        ("riscv64-linux-gnu", ".quad", 8),
        ("riscv32-linux-gnu", ".long", 4),
        ("loongarch64-linux-gnu", ".quad", 8),
        ("loongarch32-linux-gnu", ".long", 4),
        ("i386-linux-gnu", ".long", 4),
        ("powerpc64le-linux-gnu", ".quad", 8),
    ] {
        let object = clang_object(
            &t.path("weak.s"),
            &format!(
                ".text\n.globl _start\n_start: .byte 0\n.data\n.globl word\nword: {directive} w+7\n.weak w\n"
            ),
            &[&format!("--target={target}")],
        );
        for linker in [&driver, &reference] {
            let image = t.path("image");
            let result = link(
                linker,
                &image,
                &[&object],
                &["-pie", "--dynamic-linker=/runtime/loader"],
            );
            assert!(result.status.success(), "{target}: {result:?}");
            let symbols = readelf_stdout(&["--dyn-syms", "-W"], &image);
            assert!(
                !symbols.lines().any(|line| line.trim_end().ends_with(" w")),
                "{target}: {symbols}"
            );
            let relocations = readelf_stdout(&["-rW"], &image);
            assert!(
                !relocations.lines().any(|line| line.contains(" w ")),
                "{target}: {relocations}"
            );
            let bytes = read_at_va(&image, sym_addr(&image, "word"), width);
            assert_eq!(bytes[0], 7, "{target}");
            assert!(bytes[1..].iter().all(|&byte| byte == 0), "{target}");
        }
    }
}

#[test]
fn riscv_preemptible_ifunc_label_fields_are_refused_in_both_modes() {
    let t = TestDir::new();
    let lld = lld_driver(&t);
    for kind in [
        "ADD8", "SUB8", "ADD16", "SUB16", "ADD32", "SUB32", "ADD64", "SUB64", "SET6", "SUB6",
        "SET8", "SET16", "SET32",
    ] {
        let object = clang_object(
            &t.path("ifunc.s"),
            &format!(
                ".text\n.globl f\n.type f,@gnu_indirect_function\nf: ret\n.data\nfield: .reloc field,R_RISCV_{kind},f\n.dword 0\n"
            ),
            &["--target=riscv64-linux-gnu"],
        );
        for driver in [bald_executable(), lld.clone()] {
            let result = link(&driver, &t.path("library.so"), &[&object], &["-shared"]);
            assert!(!result.status.success(), "{kind}: {result:?}");
            let message = String::from_utf8_lossy(&result.stderr);
            assert!(message.contains(&format!("R_RISCV_{kind}")), "{message}");
            let bound = link(
                &driver,
                &t.path("library.so"),
                &[&object],
                &["-shared", "-Bsymbolic"],
            );
            assert!(bound.status.success(), "{kind}: {bound:?}");
        }
    }
}
