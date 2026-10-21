#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::{bald_ok, readelf_stdout};
use bald_test_support_base::fs::make_file_link;
use std::process::Command;

#[test]
fn dropped_as_needed_libraries_do_not_make_gnu_executables_dynamic() {
    let mut t = TestDir::new();
    let library_object = t.obj(
        "library.s",
        ".text\n.globl foo\nfoo: mov $42,%eax; ret\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let library = t.path("library.so");
    bald_ok(&library, &["-shared"], &[&library_object]);
    let start = t.obj("start.s", ".text\n.globl _start\n_start: mov $42,%edi; mov $60,%eax; syscall\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    let used_start = t.obj("used.s", ".text\n.globl _start\n_start: call foo; mov %eax,%edi; mov $60,%eax; syscall\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    for lld in [false, true] {
        let driver = t.path(if lld { "ld.lld" } else { "ld" });
        make_file_link(bald_executable(), &driver).unwrap();
        for (flags, dynamic, interpreter) in [
            (vec![], lld, lld),
            (vec!["-E"], lld, lld),
            (vec!["--no-dynamic-linker"], lld, false),
            (vec!["-pie"], true, true),
            (vec!["-pie", "--no-dynamic-linker"], true, false),
            (vec!["-shared"], true, false),
            (vec!["--no-as-needed"], true, true),
        ] {
            let image = t.path("image");
            output_ok(
                Command::new(&driver)
                    .args(["--no-fork", "--threads=1", "--as-needed"])
                    .arg("--dynamic-linker=/bald-test-nonexistent-loader")
                    .args(&flags)
                    .args([&start, &library])
                    .arg("-o")
                    .arg(&image)
                    .env("BALD_CACHE", "0"),
                "link with as-needed library",
            );
            let headers = readelf_stdout(&["-Wl"], &image);
            assert_eq!(
                headers.contains("DYNAMIC"),
                dynamic,
                "lld={lld} {flags:?}\n{headers}"
            );
            assert_eq!(
                headers.contains("INTERP"),
                interpreter,
                "lld={lld} {flags:?}\n{headers}"
            );
            if !dynamic {
                assert_eq!(Command::new(&image).status().unwrap().code(), Some(42));
            }
        }
        let image = t.path("used-image");
        output_ok(
            Command::new(&driver)
                .args(["--no-fork", "--threads=1", "--as-needed"])
                .arg("--dynamic-linker=/lib64/ld-linux-x86-64.so.2")
                .args([&used_start, &library])
                .arg("-o")
                .arg(&image)
                .env("BALD_CACHE", "0"),
            "link with a needed library",
        );
        assert!(readelf_stdout(&["-Wl"], &image).contains("INTERP"));
        assert_eq!(Command::new(&image).status().unwrap().code(), Some(42));
    }
}

#[test]
fn an_input_interpreter_runs_even_without_dynamic_metadata() {
    let mut t = TestDir::new();
    let loader_object = t.obj("loader.s", ".text\n.globl _start\n_start: mov $42,%edi; mov $60,%eax; syscall\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    let loader = t.path("loader");
    bald_ok(&loader, &["-pie", "--no-dynamic-linker"], &[&loader_object]);
    let start = t.obj("own-interpreter.s", &format!(".section .interp,\"a\",@progbits\n.asciz \"{}\"\n.text\n.globl _start\n_start: mov $7,%edi; mov $60,%eax; syscall\n.section .note.GNU-stack,\"\",@progbits\n", loader.display()), &[]);
    let script = t.path("layout.ld");
    std::fs::write(
        &script,
        "SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .interp : { *(.interp) } .text : { *(.text) } }",
    )
    .unwrap();
    for lld in [false, true] {
        let driver = t.path(if lld { "ld.lld" } else { "ld" });
        make_file_link(bald_executable(), &driver).unwrap();
        for flags in [
            vec![],
            vec!["-pie"],
            vec!["-shared"],
            vec!["-T", script.to_str().unwrap()],
        ] {
            let image = t.path("image");
            output_ok(
                Command::new(&driver)
                    .args(["--no-fork", "--threads=1"])
                    .args(&flags)
                    .arg(&start)
                    .arg("-o")
                    .arg(&image)
                    .env("BALD_CACHE", "0"),
                "link with an input interpreter",
            );
            let headers = readelf_stdout(&["-Wl"], &image);
            assert!(headers.contains("INTERP"), "lld={lld} {flags:?}\n{headers}");
            assert_eq!(Command::new(&image).status().unwrap().code(), Some(42));
        }
    }
}

#[test]
fn empty_interpreter_inputs_do_not_request_a_loader() {
    let mut t = TestDir::new();
    let start = t.obj("empty-interpreter.s", ".section .interp,\"a\",@progbits\n.text\n.globl _start\n_start: mov $42,%edi; mov $60,%eax; syscall\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    let script = t.path("layout.ld");
    std::fs::write(
        &script,
        "SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .interp : { *(.interp) } .text : { *(.text) } }",
    )
    .unwrap();
    for name in ["ld", "ld.lld"] {
        let driver = t.path(name);
        make_file_link(bald_executable(), &driver).unwrap();
        for flags in [
            vec![],
            vec!["-pie"],
            vec!["-shared", "-e", "_start"],
            vec!["-T", script.to_str().unwrap()],
        ] {
            let image = t.path("image");
            output_ok(
                Command::new(&driver)
                    .args(["--no-fork", "--threads=1"])
                    .args(&flags)
                    .arg(&start)
                    .arg("-o")
                    .arg(&image)
                    .env("BALD_CACHE", "0"),
                "link with an empty interpreter section",
            );
            let headers = readelf_stdout(&["-Wl"], &image);
            assert!(!headers.contains("INTERP"), "{name} {flags:?}\n{headers}");
            assert_eq!(Command::new(&image).status().unwrap().code(), Some(42));
        }
    }
}
