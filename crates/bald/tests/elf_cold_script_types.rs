// These fixtures use the Linux x86-64 loader and TLS ABI.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_base::fs::make_file_link;
use std::path::{Path, PathBuf};
use std::process::Command;

fn linkers(t: &TestDir) -> [PathBuf; 2] {
    let lld = t.path("ld.lld");
    make_file_link(bald_executable(), &lld).unwrap();
    [bald_executable(), lld]
}

fn link(t: &TestDir, linker: &Path, options: &[&str]) -> PathBuf {
    let library = t.path("library.so");
    output_ok(
        Command::new(linker)
            .env("BALD_CACHE", "off")
            .args(["--no-fork", "-shared"])
            .args(options)
            .arg("-o")
            .arg(&library)
            .args(&t.objects)
            .arg(t.path("symbols.ld")),
        "cold script-symbol link",
    );
    library
}

fn loader(t: &TestDir, tls: bool) -> PathBuf {
    let source = t.path("loader.c");
    std::fs::write(
        &source,
        format!(
            "#include <dlfcn.h>\n#include <stdlib.h>\n\
             {} int alias = 99;\n\
             int main(int argc, char **argv) {{\n\
               void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);\n\
               if (!h) return 100;\n\
               int (*get)(void) = dlsym(h, \"get\");\n\
               if (get) return get() == atoi(argv[2]) ? 0 : 101;\n\
               int *a = dlsym(h, \"alias\"), *v = dlsym(h, \"value\");\n\
               if (!a || !v || a != v) return 102;\n\
               return *a == 7 ? 0 : 103;\n}}\n",
            if tls { "__thread" } else { "" },
        ),
    )
    .unwrap();
    let executable = t.path("loader");
    output_ok(
        Command::new("cc")
            .arg(source)
            .args(["-Wl,--export-dynamic", "-ldl", "-o"])
            .arg(&executable),
        "compile script-symbol loader",
    );
    executable
}

fn tls_object(t: &mut TestDir) {
    t.compile(
        "tls.s",
        ".section .tdata,\"awT\",@progbits\n\
         .globl value\n.type value,@tls_object\n.size value,4\nvalue: .long 7\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
}

#[test]
fn forward_script_aliases_preserve_tls_type_and_runtime_address() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF compiler required");
        return;
    }
    let mut t = TestDir::new();
    tls_object(&mut t);
    let loader = loader(&t, true);
    let linkers = linkers(&t);
    for length in [1, 4, 64] {
        let mut assignments = vec!["alias = a0;".to_owned()];
        for index in 0..length {
            assignments.push(format!("a{index} = a{};", index + 1));
        }
        assignments.push(format!("a{length} = value;"));
        // Exercise a long type chain without exceeding layout's separate
        // bounded replay of forward value dependencies.
        if length == 64 {
            assignments.reverse();
        }
        std::fs::write(t.path("symbols.ld"), assignments.join("\n")).unwrap();
        for linker in &linkers {
            for threads in ["--threads=1", "--threads=8"] {
                let library = link(&t, linker, &[threads, "--gc-sections"]);
                output_ok(
                    Command::new(&loader).arg(&library),
                    "load forward TLS alias",
                );
                for table in ["--syms", "--dyn-syms"] {
                    let symbols = readelf_stdout(&[table, "-W"], &library);
                    let alias = symbols
                        .lines()
                        .find(|line| line.split_whitespace().last() == Some("alias"))
                        .unwrap_or_else(|| panic!("{symbols}"));
                    assert_eq!(alias.split_whitespace().nth(3), Some("TLS"), "{symbols}");
                }
            }
        }
    }
}

#[test]
fn self_assignments_preserve_the_previous_tls_type() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF compiler required");
        return;
    }
    let mut t = TestDir::new();
    tls_object(&mut t);
    let loader = loader(&t, true);
    std::fs::write(t.path("symbols.ld"), "alias = value; alias = alias;\n").unwrap();
    for linker in linkers(&t) {
        let library = link(&t, &linker, &[]);
        output_ok(
            Command::new(&loader).arg(library),
            "load reassigned TLS alias",
        );
    }
}

#[test]
fn symbolic_functions_keep_scripted_data_and_tls_interposable() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF compiler required");
        return;
    }
    for tls in [false, true] {
        let mut t = TestDir::new();
        let (section, sym_type, body) = if tls {
            (
                ".section .tdata,\"awT\",@progbits",
                "tls_object",
                "sub $8,%rsp\n.byte 0x66\nlea alias@TLSGD(%rip),%rdi\n\
                 .value 0x6666\nrex64\ncall __tls_get_addr@PLT\n\
                 mov (%rax),%eax\nadd $8,%rsp",
            )
        } else {
            (
                ".data",
                "object",
                "mov alias@GOTPCREL(%rip),%rax\nmov (%rax),%eax",
            )
        };
        t.compile(
            "binding.s",
            &format!(
                "{section}\n.globl value\n.type value,@{sym_type}\n.size value,4\n\
                 value: .long 7\n.text\n.globl get\n.type get,@function\n\
                 get: {body}\nret\n.section .note.GNU-stack,\"\",@progbits\n"
            ),
            &[],
        );
        std::fs::write(t.path("symbols.ld"), "alias = value;\n").unwrap();
        let list = t.path("dynamic.list");
        std::fs::write(&list, "{ alias; };\n").unwrap();
        let list_option = format!("--dynamic-list={}", list.display());
        let loader = loader(&t, tls);
        for (lld, linker) in [false, true].into_iter().zip(linkers(&t)) {
            for threads in ["--threads=1", "--threads=8"] {
                for (binding, expected) in [
                    (vec!["-Bsymbolic-functions"], "99"),
                    (vec!["-Bsymbolic-non-weak-functions"], "99"),
                    // GNU ld lets a dynamic list cancel -Bsymbolic; ld.lld
                    // keeps DF_SYMBOLIC beside one, so the loader binds the
                    // library's own definition first.
                    (
                        vec![
                            "-Bsymbolic",
                            if lld {
                                list_option.as_str()
                            } else {
                                "--dynamic-list-data"
                            },
                        ],
                        if lld { "7" } else { "99" },
                    ),
                    (vec!["-Bsymbolic"], "7"),
                ] {
                    let mut flags = vec![threads];
                    flags.extend(binding);
                    let library = link(&t, &linker, &flags);
                    output_ok(
                        Command::new(&loader).arg(library).arg(expected),
                        "load scripted interposable data",
                    );
                }
            }
        }
    }
}

#[test]
fn locally_bound_script_ifunc_aliases_call_the_implementation() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF compiler required");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "ifunc.s",
        ".text\nimplementation: mov $37,%eax\nret\n\
         .globl value\n.type value,@gnu_indirect_function\n\
         value: lea implementation(%rip),%rax\nret\n\
         .globl get\n.type get,@function\nget: jmp alias@PLT\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    std::fs::write(
        t.path("loader.c"),
        "#include <dlfcn.h>\n\
         int main(int argc, char **argv) {\n\
           void *h = dlopen(argv[1], RTLD_NOW);\n\
           if (!h) return 100;\n\
           int (*get)(void) = dlsym(h, \"get\");\n\
           int (*alias)(void) = dlsym(h, \"alias\");\n\
           if (!get || !alias) return 101;\n\
           return get() == 37 && alias() == 37 ? 0 : 102;\n}\n",
    )
    .unwrap();
    let loader = t.path("loader");
    output_ok(
        Command::new("cc")
            .arg(t.path("loader.c"))
            .args(["-ldl", "-o"])
            .arg(&loader),
        "compile IFUNC loader",
    );
    let linkers = linkers(&t);
    for script in [
        "alias = value;\n",
        "alias = middle; middle = value;\n",
        "alias = 1 ? value : get;\n",
    ] {
        std::fs::write(t.path("symbols.ld"), script).unwrap();
        for linker in &linkers {
            // LLD intentionally copies a type only for a bare symbol.
            if linker == &linkers[1] && script.contains('?') {
                continue;
            }
            for threads in ["--threads=1", "--threads=8"] {
                for strip in ["--strip-all", "--discard-none"] {
                    let library =
                        link(&t, linker, &[threads, "-Bsymbolic", "--gc-sections", strip]);
                    output_ok(
                        Command::new(&loader).arg(&library),
                        "run scripted IFUNC alias and its export",
                    );
                    let relocations = readelf_stdout(&["-rW"], &library);
                    assert!(relocations.contains("IRELATIVE"), "{relocations}");
                }
            }
        }
    }
}

#[test]
fn conditional_script_aliases_use_only_the_evaluated_type_sources() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF compiler required");
        return;
    }
    let mut t = TestDir::new();
    tls_object(&mut t);
    t.compile(
        "other.s",
        ".data\n.globl other\n.type other,@object\nother: .long 9\n\
        .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let loader = loader(&t, true);
    // GNU copies the type of symbols actually evaluated, including the
    // condition. DEFINED itself is not a symbol-value read.
    for expr in [
        "1 ? value : other",
        "0 ? other : value",
        "DEFINED(value) ? value : other",
        "!DEFINED(missing) ? value : other",
        "1 ? (0 ? other : value) : other",
    ] {
        std::fs::write(t.path("symbols.ld"), format!("alias = {expr};\n")).unwrap();
        for threads in ["--threads=1", "--threads=8"] {
            let library = link(&t, &bald_executable(), &[threads, "--gc-sections"]);
            output_ok(
                Command::new(&loader).arg(&library),
                "load conditional TLS alias",
            );
            for table in ["--dyn-syms", "--syms"] {
                let symbols = readelf_stdout(&[table, "-W"], &library);
                let alias = symbols
                    .lines()
                    .find(|line| line.split_whitespace().last() == Some("alias"))
                    .unwrap();
                assert_eq!(alias.split_whitespace().nth(3), Some("TLS"), "{symbols}");
            }
        }
    }
}
