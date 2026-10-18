#![cfg(not(windows))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_libc::glibc_static_available;
use bald_test_support_base::elf_tools::{available, readelf_stdout};
use bald_test_support_base::fs::make_file_link;
use std::path::{Path, PathBuf};
use std::process::Command;

fn host() -> bool {
    if elf_x86_64_host() && glibc_static_available() {
        true
    } else {
        eprintln!("skipping: x86-64 ELF compiler and glibc required");
        false
    }
}

fn loader(t: &TestDir, definitions: &str) -> PathBuf {
    let source = t.path("loader.c");
    std::fs::write(
        &source,
        format!(
            "#include <dlfcn.h>\n#include <stdlib.h>\n{definitions}\n\
             int main(int argc, char **argv) {{\n\
               void *h = dlopen(argv[1], RTLD_NOW);\n\
               if (!h) return 100;\n\
               int (*get)(void) = dlsym(h, argv[2]);\n\
               if (!get) return 101;\n\
               return get() == atoi(argv[3]) ? 0 : 102;\n}}\n"
        ),
    )
    .unwrap();
    let exe = t.path("loader");
    output_ok(
        Command::new("cc")
            .arg(&source)
            .args(["-Wl,--export-dynamic", "-ldl", "-o"])
            .arg(&exe),
        "compile interposer and loader",
    );
    exe
}

fn check_runtime(loader: &Path, library: &Path, name: &str, expected: i32) {
    output_ok(
        Command::new(loader)
            .arg(library)
            .arg(name)
            .arg(expected.to_string()),
        &format!("{name} should return {expected}"),
    );
}

fn cold_link(t: &TestDir, linker: &Path, library: &Path, flags: &[&str]) {
    output_ok(
        Command::new(linker)
            .env("BALD_CACHE", "off")
            .args(["--no-fork", "-shared"])
            .args(flags)
            .arg("-o")
            .arg(library)
            .args(&t.objects),
        &format!("cold shared link {flags:?}"),
    );
}

#[test]
fn protected_common_references_bind_locally() {
    if !host() {
        return;
    }
    for reference in [
        "mov target(%rip), %eax",
        "mov target@GOTPCREL(%rip), %rax\n mov (%rax), %eax",
    ] {
        let mut t = TestDir::new();
        t.compile(
            "common.s",
            &format!(
                ".text\n.globl get\n.type get,@function\nget:\n {reference}\n ret\n\
                 .protected target\n.comm target,4,4\n\
                 .section .note.GNU-stack,\"\",@progbits\n"
            ),
            &[],
        );
        let loader = loader(&t, "int target = 99;");
        for threads in ["--threads=1", "--threads=8"] {
            let library = t.path("common.so");
            cold_link(
                &t,
                &bald_executable(),
                &library,
                &["--gc-sections", threads],
            );
            check_runtime(&loader, &library, "get", 0);
            let relocations = readelf_stdout(&["-rW"], &library);
            assert!(!relocations.contains("target"), "{relocations}");
        }
    }
}

#[test]
fn protected_common_cross_references_bind_locally() {
    if !available("clang") {
        eprintln!("skipping: clang required for cross assembly");
        return;
    }
    let targets = output_ok(
        Command::new("clang").arg("--print-targets"),
        "list clang targets",
    );
    let targets = String::from_utf8_lossy(&targets.stdout);
    for (target, backend, body) in [
        (
            "aarch64-linux-gnu",
            "aarch64",
            "adrp x0,target\n ldr w0,[x0,:lo12:target]\n ret",
        ),
        (
            "riscv64-linux-gnu",
            "riscv64",
            ".option norelax\n lla a0,target\n lw a0,0(a0)\n ret",
        ),
    ] {
        if !targets
            .lines()
            .any(|line| line.split_whitespace().next() == Some(backend))
        {
            eprintln!("skipping: clang has no {backend} target");
            continue;
        }
        let mut t = TestDir::new();
        let source = t.path("cross.s");
        std::fs::write(
            &source,
            format!(".text\n.globl get\n.type get,%function\nget:\n {body}\n.protected target\n.comm target,4,4\n"),
        )
        .unwrap();
        let object = t.path("cross.o");
        output_ok(
            Command::new("clang")
                .arg(format!("--target={target}"))
                .arg("-c")
                .arg(&source)
                .arg("-o")
                .arg(&object),
            &format!("assemble {target}"),
        );
        t.objects.push(object);
        let library = t.path("cross.so");
        cold_link(&t, &bald_executable(), &library, &["--gc-sections"]);
        let relocations = readelf_stdout(&["-rW"], &library);
        assert!(!relocations.contains("target"), "{target}: {relocations}");
    }
}

#[test]
fn defsym_aliases_inherit_gnu_visibility() {
    if !host() {
        return;
    }
    for visibility in ["default", "protected", "hidden", "internal"] {
        let mut t = TestDir::new();
        let directive = if visibility == "default" {
            String::new()
        } else {
            format!(".{visibility} target\n")
        };
        t.compile(
            "alias.s",
            &format!(
                ".section .text.target,\"ax\",@progbits\n\
                 .globl target\n.type target,@function\n{directive}\n\
                 target: mov $7,%eax\n ret\n\
                 .text\n.globl middle\n.type middle,@function\n\
                 middle: mov $11,%eax\n ret\n\
                 .globl get\n.type get,@function\nget: jmp alias@PLT\n\
                 .section .note.GNU-stack,\"\",@progbits\n"
            ),
            &[],
        );
        let loader = loader(&t, "int alias(void) { return 99; }");
        let lld = t.path("ld.lld");
        make_file_link(bald_executable(), &lld).unwrap();
        for (linker, gnu) in [(bald_executable(), true), (lld, false)] {
            for threads in ["--threads=1", "--threads=8"] {
                let library = t.path("alias.so");
                cold_link(
                    &t,
                    &linker,
                    &library,
                    &[
                        "--gc-sections",
                        threads,
                        "--defsym=alias=middle",
                        "--defsym=middle=target",
                    ],
                );
                let local = gnu && visibility != "default";
                check_runtime(&loader, &library, "get", if local { 7 } else { 99 });
                let dynsyms = readelf_stdout(&["--dyn-syms", "-W"], &library);
                let alias = dynsyms.lines().find(|line| line.ends_with(" alias"));
                if gnu && matches!(visibility, "hidden" | "internal") {
                    assert!(alias.is_none(), "private alias exported:\n{dynsyms}");
                } else {
                    let alias = alias.unwrap_or_else(|| panic!("missing alias:\n{dynsyms}"));
                    assert_eq!(
                        alias.contains("PROTECTED"),
                        gnu && visibility == "protected",
                        "{alias}"
                    );
                }
            }
        }
    }
}

#[test]
fn strong_defsym_aliases_of_weak_functions_bind_symbolically() {
    if !host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "weak.s",
        ".text\n.weak target\n.type target,@function\ntarget: mov $7,%eax\n ret\n\
         .globl get\n.type get,@function\nget: jmp alias@PLT\n\
         .globl get_weak\n.type get_weak,@function\nget_weak: jmp target@PLT\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let loader = loader(
        &t,
        "int alias(void) { return 99; } int target(void) { return 93; }",
    );
    for (binding, alias_value, target_value) in [
        ("-Bno-symbolic", 99, 93),
        ("-Bsymbolic-non-weak", 7, 93),
        ("-Bsymbolic-non-weak-functions", 7, 93),
        ("-Bsymbolic", 7, 7),
    ] {
        for threads in ["--threads=1", "--threads=8"] {
            let library = t.path("weak.so");
            cold_link(
                &t,
                &bald_executable(),
                &library,
                &[binding, threads, "--defsym=alias=target"],
            );
            check_runtime(&loader, &library, "get", alias_value);
            check_runtime(&loader, &library, "get_weak", target_value);
        }
    }
}
