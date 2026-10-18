// These fixtures use the Linux x86-64 dynamic loader.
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

fn loader(t: &TestDir) -> PathBuf {
    let source = t.path("loader.c");
    std::fs::write(
        &source,
        "#include <dlfcn.h>\n\
         int main(int argc, char **argv) {\n\
           void *h = dlopen(argv[1], RTLD_NOW);\n\
           if (!h) return 100;\n\
           void *expected = dlsym(h, argv[2]);\n\
           void *alias = dlsym(h, argv[3]);\n\
           void *(*get)(void) = dlsym(h, \"get\");\n\
           if (!expected || !alias || !get) return 101;\n\
           if (alias != expected) return 102;\n\
           return get() == (void *)((char *)expected + (argc > 4 ? 3 : 0)) ? 0 : 103;\n}\n",
    )
    .unwrap();
    let exe = t.path("loader");
    output_ok(
        Command::new("cc")
            .arg(source)
            .args(["-ldl", "-o"])
            .arg(&exe),
        "compile alias loader",
    );
    exe
}

fn link(t: &TestDir, linker: &Path, output: &Path, flags: &[&str]) {
    output_ok(
        Command::new(linker)
            .env("BALD_CACHE", "off")
            .args(["--no-fork", "-shared"])
            .args(flags)
            .arg("-o")
            .arg(output)
            .args(&t.objects),
        "cold shared alias link",
    );
}

fn symbol_section(table: &str, name: &str) -> String {
    table
        .lines()
        .find(|line| line.split_whitespace().last() == Some(name))
        .unwrap_or_else(|| panic!("missing {name}:\n{table}"))
        .split_whitespace()
        .nth(6)
        .unwrap()
        .to_owned()
}

#[test]
fn marker_shaped_aliases_keep_the_target_section_in_dynsym() {
    if !host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "markers.s",
        ".text\n.globl get\n.type get,@function\n\
         get: lea __start_items(%rip),%rax\n ret\n\
         .section items,\"aw\",@progbits\n.long 37\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let loader = loader(&t);
    let lld = t.path("ld.lld");
    make_file_link(bald_executable(), &lld).unwrap();
    for linker in [bald_executable(), lld] {
        for threads in ["--threads=1", "--threads=8"] {
            for alias in ["__start_other", "__stop_other"] {
                let library = t.path("markers.so");
                link(
                    &t,
                    &linker,
                    &library,
                    &[
                        threads,
                        "--gc-sections",
                        "-z",
                        "nostart-stop-gc",
                        &format!("--defsym={alias}=middle"),
                        "--defsym=middle=__start_items",
                    ],
                );
                output_ok(
                    Command::new(&loader)
                        .arg(&library)
                        .args(["__start_items", alias]),
                    "load marker-shaped alias",
                );
                for table in ["--dyn-syms", "--syms"] {
                    let symbols = readelf_stdout(&[table, "-W"], &library);
                    assert_eq!(
                        symbol_section(&symbols, alias),
                        symbol_section(&symbols, "__start_items")
                    );
                }
            }
        }
    }
}

#[test]
fn aliases_of_absolute_script_symbols_stay_absolute() {
    if !host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "absolute.s",
        ".text\n.globl get\n.type get,@function\nget: mov pointer(%rip),%rax\n ret\n\
         .data\npointer: .quad alias+3\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    // The loader compares both the export and its stored address, including
    // the relocation's addend.
    let script = t.path("fixed.ld");
    let script_flag = script.to_str().unwrap();
    let loader = loader(&t);
    let lld = t.path("ld.lld");
    make_file_link(bald_executable(), &lld).unwrap();
    for linker in [bald_executable(), lld] {
        for threads in ["--threads=1", "--threads=8"] {
            // One address lies inside .text; its numerical coincidence must
            // not turn the absolute alias into a section-relative symbol.
            for value in [0x1000, 0x12345] {
                std::fs::write(&script, format!("fixed = {value};\n")).unwrap();
                let library = t.path("absolute.so");
                link(
                    &t,
                    &linker,
                    &library,
                    &[
                        threads,
                        "-Bsymbolic",
                        script_flag,
                        "--defsym=alias=middle",
                        "--defsym=middle=fixed",
                    ],
                );
                // get returns alias+3; compare alias's export separately.
                output_ok(
                    Command::new(&loader)
                        .arg(&library)
                        .args(["fixed", "alias", "addend"]),
                    "load pointer to absolute alias",
                );
                for table in ["--dyn-syms", "--syms"] {
                    let symbols = readelf_stdout(&[table, "-W"], &library);
                    for name in ["fixed", "middle", "alias"] {
                        assert_eq!(symbol_section(&symbols, name), "ABS", "{symbols}");
                    }
                }
                let relocations = readelf_stdout(&["-rW"], &library);
                assert!(!relocations.contains("R_X86_64_RELATIVE"), "{relocations}");
            }
        }
    }
}

#[test]
fn implicit_script_expressions_can_read_defsym_alias_chains() {
    if !host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "read.s",
        ".text\n.globl get\n.type get,@function\nget: mov pointer(%rip),%rax\n ret\n\
         .data\n.globl data\n.type data,@object\ndata: .long 7\n\
         pointer: .quad through\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let script = t.path("read.ld");
    let loader = loader(&t);
    let lld = t.path("ld.lld");
    make_file_link(bald_executable(), &lld).unwrap();
    for linker in [bald_executable(), lld] {
        for threads in ["--threads=1", "--threads=8"] {
            for target in ["0x12345", "data", "data - data + 0x12345"] {
                // The read precedes the assignment. Neither an alias nor a
                // forward reference may capture a provisional zero value.
                std::fs::write(&script, format!("through = alias; fixed = {target};\n")).unwrap();
                let library = t.path("read.so");
                link(
                    &t,
                    &linker,
                    &library,
                    &[
                        threads,
                        "-Bsymbolic",
                        script.to_str().unwrap(),
                        "--defsym=alias=middle",
                        "--defsym=middle=fixed",
                    ],
                );
                output_ok(
                    Command::new(&loader)
                        .arg(&library)
                        .args(["fixed", "through"]),
                    "load script read through aliases",
                );
                let relocations = readelf_stdout(&["-rW"], &library);
                assert_eq!(
                    relocations.contains("R_X86_64_RELATIVE"),
                    target == "data",
                    "{target}: {relocations}"
                );
                for table in ["--dyn-syms", "--syms"] {
                    let symbols = readelf_stdout(&[table, "-W"], &library);
                    assert_eq!(
                        symbol_section(&symbols, "through"),
                        symbol_section(&symbols, "fixed"),
                        "{symbols}"
                    );
                }
            }
        }
    }
}

#[test]
fn implicit_script_alias_dependencies_settle_before_the_layout_pass_limit() {
    if !host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "chain.s",
        ".text\n.globl get\n.type get,@function\nget: mov pointer(%rip),%rax\n ret\n\
         .data\npointer: .quad through\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let script = t.path("chain.ld");
    std::fs::write(&script, "through = alias_0; fixed = 0x12345;\n").unwrap();
    let loader = loader(&t);
    let library = t.path("chain.so");
    for reverse in [false, true] {
        let mut aliases: Vec<_> = (0..64)
            .map(|index| {
                format!(
                    "--defsym=alias_{index}={}",
                    if index == 63 {
                        "fixed".to_owned()
                    } else {
                        format!("alias_{}", index + 1)
                    }
                )
            })
            .collect();
        if reverse {
            aliases.reverse();
        }
        let mut flags = vec!["-Bsymbolic", script.to_str().unwrap()];
        flags.extend(aliases.iter().map(String::as_str));
        link(&t, &bald_executable(), &library, &flags);
        output_ok(
            Command::new(&loader)
                .arg(&library)
                .args(["fixed", "through"]),
            "load long implicit-script alias dependency",
        );
    }
}

#[test]
fn an_implicit_script_can_override_an_alias_with_a_relative_assignment() {
    if !host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "override.s",
        ".text\n.globl get\n.type get,@function\nget: mov pointer(%rip),%rax\n ret\n\
         .data\n.globl data\n.type data,@object\ndata: .long 7\n\
         pointer: .quad alias\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let script = t.path("override.ld");
    std::fs::write(&script, "alias = data; fixed = 0x12345;\n").unwrap();
    let loader = loader(&t);
    let lld = t.path("ld.lld");
    make_file_link(bald_executable(), &lld).unwrap();
    for linker in [bald_executable(), lld] {
        let library = t.path("override.so");
        link(
            &t,
            &linker,
            &library,
            &[
                "-Bsymbolic",
                "--defsym=alias=fixed",
                script.to_str().unwrap(),
            ],
        );
        output_ok(
            Command::new(&loader).arg(&library).args(["data", "alias"]),
            "load script override of alias",
        );
        for table in ["--dyn-syms", "--syms"] {
            let symbols = readelf_stdout(&[table, "-W"], &library);
            assert_eq!(
                symbol_section(&symbols, "alias"),
                symbol_section(&symbols, "data")
            );
        }
    }
}
