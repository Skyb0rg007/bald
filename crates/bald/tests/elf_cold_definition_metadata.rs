//! Execute cold links whose script/command-line definitions cross ELF phases.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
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
            .args(flags)
            .arg("-o")
            .arg(output)
            .args(inputs),
        "cold definition-metadata link",
    );
}

fn symbol_count(output: &Path, name: &str) -> usize {
    readelf_stdout(&["--dyn-syms", "-W"], output)
        .lines()
        .filter(|line| line.split_whitespace().last() == Some(name))
        .count()
}

#[test]
fn executable_exports_explicit_definitions_needed_by_a_dso() {
    if !host() {
        return;
    }
    let mut t = TestDir::new();
    let provider = t.obj(
        "provider.s",
        ".text\n.globl get\n.type get,@function\n\
         get: mov alias@GOTPCREL(%rip),%rax\n ret\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let library = t.path("provider.so");
    link(Path::new("ld"), &library, &[provider], &["-shared"]);
    let main = t.obj(
        "main.s",
        ".text\n.globl _start\n\
         _start: call get@PLT\n lea target(%rip),%rdx\n\
         cmp %rdx,%rax\n sete %dil\n movzbl %dil,%edi\n\
         mov $60,%eax\n syscall\n\
         .section .data.target,\"aw\",@progbits\n.globl target\n\
         target: .long 7\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let script = t.path("aliases.ld");
    let executable = t.path("out");
    let lld = t.path("ld.lld");
    make_file_link(bald_executable(), &lld).unwrap();
    for (definition, command_line, expected) in [
        ("alias = target + 0;", None, 1),
        ("alias = 7;", None, 0),
        ("unused = 0;", Some("--defsym=alias=7"), 0),
    ] {
        std::fs::write(&script, definition).unwrap();
        for linker in [PathBuf::from("ld"), bald_executable(), lld.clone()] {
            for gc in [false, true] {
                let mut flags = vec!["--dynamic-linker=/lib64/ld-linux-x86-64.so.2"];
                if gc {
                    flags.push("--gc-sections");
                }
                if let Some(option) = command_line {
                    flags.push(option);
                }
                link(
                    &linker,
                    &executable,
                    &[main.clone(), library.clone(), script.clone()],
                    &flags,
                );
                let result = Command::new(&executable).output().unwrap();
                assert_eq!(
                    result.status.code(),
                    Some(expected),
                    "{linker:?}, {definition}, gc={gc}: {result:?}"
                );
                assert_eq!(symbol_count(&executable, "alias"), 1);
            }
        }
    }
}

fn tls_fixture(t: &mut TestDir) -> (PathBuf, PathBuf) {
    let object = t.obj(
        "tls.s",
        ".section .tdata,\"awT\",@progbits\n\
         .globl value\n.type value,@tls_object\n.size value,4\nvalue: .long 7\n\
         .text\n.globl other\n.type other,@function\nother: ret\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let source = t.path("loader.c");
    std::fs::write(
        &source,
        "#include <dlfcn.h>\n#include <stdio.h>\n\
         int main(int argc, char **argv) {\n\
           void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);\n\
           if (!h) { puts(dlerror()); return 100; }\n\
           int *a = dlsym(h, \"alias\"), *v = dlsym(h, \"value\");\n\
           return !a || !v || a != v || *a != 7;\n}\n",
    )
    .unwrap();
    let loader = t.path("loader");
    output_ok(
        Command::new("cc")
            .arg(source)
            .args(["-ldl", "-o"])
            .arg(&loader),
        "compile TLS alias loader",
    );
    (object, loader)
}

#[test]
fn command_line_aliases_of_script_tls_symbols_keep_their_type() {
    if !host() {
        return;
    }
    let mut t = TestDir::new();
    let (object, loader) = tls_fixture(&mut t);
    let script = t.path("aliases.ld");
    std::fs::write(&script, "typed = value;").unwrap();
    let library = t.path("tls.so");
    let lld = t.path("ld.lld");
    make_file_link(bald_executable(), &lld).unwrap();
    for linker in [PathBuf::from("ld"), bald_executable(), lld] {
        for chain in [
            vec!["--defsym=alias=typed"],
            vec!["--defsym=alias=middle", "--defsym=middle=typed"],
        ] {
            let mut flags = vec!["-shared", "--gc-sections"];
            flags.extend(chain);
            link(&linker, &library, &[object.clone(), script.clone()], &flags);
            output_ok(
                Command::new(&loader).arg(&library),
                "load typed alias chain",
            );
            assert_eq!(symbol_count(&library, "alias"), 1);
        }
    }
}

#[test]
fn conditional_tls_types_ignore_condition_symbols_and_use_assignment_history() {
    if !host() {
        return;
    }
    let mut t = TestDir::new();
    let (object, loader) = tls_fixture(&mut t);
    let script = t.path("aliases.ld");
    let library = t.path("tls.so");
    let mut cases = [
        "flag = 1; alias = flag ? value : other;",
        "flag = 0; alias = flag ? other : value; flag = 1;",
        "alias = flag ? value : other; flag = 1;",
        "flag = 1; alias = flag ? value : 0;",
    ]
    .map(str::to_owned)
    .to_vec();
    let mut history = "flag = 0;\n".to_owned();
    for _ in 0..512 {
        history.push_str("flag = flag + 1;\n");
    }
    history.push_str("alias = flag == 512 ? value : other;");
    cases.push(history);
    for assignments in &cases {
        std::fs::write(&script, assignments).unwrap();
        for linker in [PathBuf::from("ld"), bald_executable()] {
            link(
                &linker,
                &library,
                &[object.clone(), script.clone()],
                &["-shared"],
            );
            output_ok(Command::new(&loader).arg(&library), assignments);
        }
    }
}

#[test]
fn resolved_defsym_references_do_not_reenter_dynsym_as_naked_imports() {
    if !host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "aliases.s",
        ".comm target,4,4\n.text\n.globl get\n.type get,@function\n\
         get: mov alias@GOTPCREL(%rip),%rax\n mov (%rax),%eax\n ret\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let version = t.path("private.ver");
    std::fs::write(&version, "{ global: get; local: *; };").unwrap();
    let version_option = format!("--version-script={}", version.display());
    let source = t.path("loader.c");
    std::fs::write(
        &source,
        "#include <dlfcn.h>\n#include <stdlib.h>\n\
         int main(int argc, char **argv) {\n\
         void *h = dlopen(argv[1], RTLD_NOW); if (!h) return 100;\n\
         int (*get)(void) = dlsym(h, \"get\");\n\
         void *alias = dlsym(h, \"alias\");\n\
         return !get || get() != 0 || !!alias != atoi(argv[2]); }\n",
    )
    .unwrap();
    let loader = t.path("loader");
    output_ok(
        Command::new("cc")
            .arg(source)
            .args(["-ldl", "-o"])
            .arg(&loader),
        "compile private alias loader",
    );
    for private in [false, true] {
        for hash in ["--hash-style=sysv", "--hash-style=gnu", "--hash-style=both"] {
            let library = t.path("aliases.so");
            let mut flags = vec!["-shared", "-Bsymbolic", "--defsym=alias=target", hash];
            if private {
                flags.push(&version_option);
            }
            link(
                &bald_executable(),
                &library,
                std::slice::from_ref(&object),
                &flags,
            );
            assert_eq!(
                symbol_count(&library, "alias"),
                usize::from(!private),
                "{hash}"
            );
            output_ok(
                Command::new(&loader)
                    .arg(&library)
                    .arg(if private { "0" } else { "1" }),
                "look up a public/private alias",
            );
        }
    }
}

#[test]
fn command_line_aliases_of_script_ifuncs_call_the_implementation() {
    if !host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "ifunc.s",
        ".text\n.globl value\n.type value,@gnu_indirect_function\n\
         value: lea implementation(%rip),%rax\n ret\n\
         implementation: mov $23,%eax\n ret\n\
         .globl get\n.type get,@function\nget: jmp alias@PLT\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let script = t.path("aliases.ld");
    let source = t.path("loader.c");
    std::fs::write(
        &source,
        "#include <dlfcn.h>\nint main(int argc, char **argv) {\n\
         void *h = dlopen(argv[1], RTLD_NOW); if (!h) return 100;\n\
         int (*get)(void) = dlsym(h, \"get\");\n\
         int (*alias)(void) = dlsym(h, \"alias\");\n\
         return !get || !alias || get() != 23 || alias() != 23; }\n",
    )
    .unwrap();
    let loader = t.path("loader");
    output_ok(
        Command::new("cc")
            .arg(source)
            .args(["-ldl", "-o"])
            .arg(&loader),
        "compile IFUNC alias loader",
    );
    for (assignments, options) in [
        ("typed = value;", vec!["--defsym=alias=typed"]),
        ("flag = 1; alias = flag ? value : 0;", vec![]),
    ] {
        std::fs::write(&script, assignments).unwrap();
        for linker in [PathBuf::from("ld"), bald_executable()] {
            let library = t.path("ifunc.so");
            let mut flags = vec!["-shared", "-Bsymbolic", "--gc-sections"];
            flags.extend(&options);
            link(&linker, &library, &[object.clone(), script.clone()], &flags);
            output_ok(
                Command::new(&loader).arg(&library),
                "call script IFUNC alias",
            );
        }
    }
}
