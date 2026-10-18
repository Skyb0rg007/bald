// These fixtures execute Linux x86-64 syscalls and use its ELF loader.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_base::fs::make_file_link;
use std::path::{Path, PathBuf};
use std::process::Command;

fn host() -> bool {
    if elf_x86_64_host() {
        true
    } else {
        eprintln!("skipping: x86-64 ELF compiler required");
        false
    }
}

fn link(linker: &Path, output: &Path, inputs: &[PathBuf], flags: &[&str]) {
    output_ok(
        Command::new(linker)
            .env("BALD_CACHE", "off")
            .arg("--no-fork")
            .args(flags)
            .arg("-o")
            .arg(output)
            .args(inputs),
        "cold alias link",
    );
}

#[test]
fn forward_aliases_follow_replaced_input_definitions() {
    if !host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "chain.s",
        ".text\n.globl _start,middle,target\n\
         _start: call alias\n mov %eax,%edi\n mov $60,%eax\n syscall\n\
         .type middle,@function\nmiddle: mov $11,%eax\n ret\n\
         .type target,@function\ntarget: mov $23,%eax\n ret\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let lld = t.path("ld.lld");
    make_file_link(bald_executable(), &lld).unwrap();
    for linker in [bald_executable(), lld] {
        for threads in ["--threads=1", "--threads=8"] {
            for partial in [false, true] {
                let flags = [
                    "--defsym=alias=middle",
                    "--defsym=middle=target",
                    threads,
                    if partial { "-r" } else { "--gc-sections" },
                ];
                let output = t.path("out");
                link(&linker, &output, &t.objects, &flags);
                if partial {
                    let object = t.path("partial.o");
                    std::fs::rename(&output, &object).unwrap();
                    link(&linker, &output, &[object], &["--gc-sections", threads]);
                }
                assert_eq!(run(&output).status.code(), Some(23));
            }
        }
    }
}

#[test]
fn size_relocations_use_the_alias_size_instead_of_its_body_size() {
    if !host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "size.s",
        ".text\n.globl _start\n\
         _start: mov $alias@SIZE+1,%edi\n add size32(%rip),%edi\n\
         add size64(%rip),%edi\n mov $60,%eax\n syscall\n\
         .section .rodata,\"a\",@progbits\n\
         size32: .long alias@SIZE+2\nsize64: .quad alias@SIZE+3\n\
         .data\n.globl target\n.type target,@object\n.size target,37\n\
         target: .zero 37\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    for threads in ["--threads=1", "--threads=8"] {
        for mode in ["-static", "-pie"] {
            let output = t.path("out");
            link(
                &bald_executable(),
                &output,
                &t.objects,
                &[
                    mode,
                    "--no-dynamic-linker",
                    "--gc-sections",
                    "--defsym=alias=target",
                    threads,
                ],
            );
            assert_eq!(run(&output).status.code(), Some(6));
        }
    }
}

#[test]
fn aliases_of_unique_objects_are_global_and_stay_local_to_dlopen_groups() {
    if !host() {
        return;
    }
    let mut t = TestDir::new();
    let loader_source = t.path("loader.c");
    std::fs::write(
        &loader_source,
        "#include <dlfcn.h>\n\
         int main(int argc, char **argv) {\n\
           for (int i=1; i<3; ++i) {\n\
             void *h = dlopen(argv[i], RTLD_NOW | RTLD_LOCAL);\n\
             if (!h) return 100;\n\
             int (*get)(void) = dlsym(h, \"get\");\n\
             if (!get || get() != (i == 1 ? 7 : 19)) return 101;\n\
           }\n return 0;\n}\n",
    )
    .unwrap();
    let loader = t.path("loader");
    output_ok(
        Command::new("cc")
            .arg(&loader_source)
            .arg("-ldl")
            .arg("-o")
            .arg(&loader),
        "compile local-scope loader",
    );
    for threads in ["--threads=1", "--threads=8"] {
        for partial in [false, true] {
            let mut libraries = Vec::new();
            for (index, value) in [(1, 7), (2, 19)] {
                let target = format!("target_{index}");
                let object = t.obj(
                    &format!("unique{index}.s"),
                    &format!(
                        ".data\n.globl {target}\n.type {target},@gnu_unique_object\n\
                         .size {target},4\n{target}: .long {value}\n\
                         .text\n.globl get\n.type get,@function\n\
                         get: mov alias@GOTPCREL(%rip),%rax\n mov (%rax),%eax\n ret\n\
                         .section .note.GNU-stack,\"\",@progbits\n"
                    ),
                    &[],
                );
                let library = t.path(&format!("unique{index}.so"));
                link(
                    &bald_executable(),
                    &library,
                    &[object],
                    &[
                        if partial { "-r" } else { "-shared" },
                        &format!("--defsym=alias={target}"),
                        threads,
                    ],
                );
                if partial {
                    let object = t.path(&format!("partial{index}.o"));
                    std::fs::rename(&library, &object).unwrap();
                    link(
                        &bald_executable(),
                        &library,
                        &[object],
                        &["-shared", threads],
                    );
                }
                libraries.push((library, target));
            }
            output_ok(
                Command::new(&loader).args(libraries.iter().map(|(path, _)| path)),
                "load independent local groups",
            );
            for (library, target) in libraries {
                for table in ["--dyn-syms", "--syms"] {
                    let symbols = readelf_stdout(&[table, "-W"], &library);
                    let alias = symbols
                        .lines()
                        .find(|line| line.ends_with(" alias"))
                        .unwrap();
                    assert!(alias.contains(" GLOBAL "), "{symbols}");
                    let original = symbols
                        .lines()
                        .find(|line| line.ends_with(&format!(" {target}")))
                        .unwrap();
                    assert!(original.contains(" UNIQUE "), "{symbols}");
                }
            }
        }
    }
}

#[test]
fn seeded_alias_cycles_keep_gnu_assignment_order_and_unseeded_cycles_fail() {
    if !host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "cycle.s",
        ".text\n.globl _start,middle,target\n\
         _start: call alias\n mov %eax,%edi\n mov $60,%eax\n syscall\n\
         middle: mov $11,%eax\n ret\ntarget: mov $23,%eax\n ret\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    for threads in ["--threads=1", "--threads=8"] {
        let output = t.path("out");
        link(
            &bald_executable(),
            &output,
            &t.objects,
            &[
                "--defsym=alias=middle",
                "--defsym=middle=target",
                "--defsym=target=middle",
                threads,
            ],
        );
        assert_eq!(run(&output).status.code(), Some(23));
        let result = Command::new(bald_executable())
            .env("BALD_CACHE", "off")
            .args([
                "--no-fork",
                "--defsym=alias=missing_a",
                "--defsym=missing_a=missing_b",
                "--defsym=missing_b=missing_a",
                threads,
                "-o",
            ])
            .arg(&output)
            .args(&t.objects)
            .output()
            .unwrap();
        assert!(!result.status.success());
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(stderr.contains("undefined or cyclic"), "{stderr}");
    }
}
