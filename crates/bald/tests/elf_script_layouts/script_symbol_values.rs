// These regressions execute the Linux x86-64 dynamic loader.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_base::fs::make_file_link;
use std::path::{Path, PathBuf};
use std::process::Command;

fn loader(t: &TestDir) -> PathBuf {
    let source = t.path("loader.c");
    std::fs::write(
        &source,
        "#include <dlfcn.h>\n#include <stdint.h>\n#include <stdlib.h>\n\
        int main(int argc, char **argv) {\n\
          void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);\n\
          if (!h) return 100;\n\
          uintptr_t (*get)(void) = dlsym(h, \"get\");\n\
          uintptr_t alias = (uintptr_t)dlsym(h, \"alias\");\n\
          if (argc > 2 && argv[2][0] == 'i') {\n\
            uintptr_t pointer = get ? get() : 0;\n\
            return !pointer || alias || dlsym(h, \"value\") ||\n\
                *(int *)pointer != 7;\n\
          }\n\
          uintptr_t expected = argc > 2 ? strtoull(argv[2], 0, 0) :\n\
              (uintptr_t)dlsym(h, \"value\");\n\
          return !get || alias != (argc > 3 ? 0 : expected) || get() != expected;\n}\n",
    )
    .unwrap();
    let executable = t.path("loader");
    output_ok(Command::new("cc").arg(source).args(["-ldl", "-o"]).arg(&executable), "compile script-value loader");
    executable
}

fn fixture(t: &mut TestDir) {
    t.compile(
        "values.s",
        ".text\n.globl get\n.type get,@function\n\
        get: mov pointer(%rip),%rax\nret\n\
        .data\npointer: .quad alias\n\
        .globl value\n.type value,@object\nvalue: .long 7\n\
        .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
}

fn link(t: &TestDir, linker: &Path, flags: &[&str]) -> PathBuf {
    let output = t.path("library.so");
    let script = t.path("symbols.ld");
    let mut command = Command::new(linker);
    command
        .env("BALD_CACHE", "0")
        .args(["--no-fork", "-shared", "-Bsymbolic"])
        .args(flags)
        .arg("-o")
        .arg(&output)
        .args(&t.objects);
    // GNU positional INSERT scripts have no default-script anchor to augment.
    if std::fs::read_to_string(&script).unwrap().contains("INSERT") {
        command.arg("-T");
    }
    output_ok(command.arg(&script), "cold script-value link");
    output
}

fn partial_link(t: &TestDir, linker: &Path) -> PathBuf {
    let object = t.path("partial.o");
    output_ok(
        Command::new(linker)
            .env("BALD_CACHE", "0")
            .args(["--no-fork", "-r", "-o"])
            .arg(&object)
            .args(&t.objects)
            .arg("-T")
            .arg(t.path("symbols.ld")),
        "partial script PROVIDE link",
    );
    let output = t.path("library.so");
    output_ok(
        Command::new(linker)
            .env("BALD_CACHE", "0")
            .args(["--no-fork", "-shared", "-Bsymbolic", "-o"])
            .arg(&output)
            .arg(&object),
        "final script PROVIDE link",
    );
    output
}

#[test]
fn reassigned_fixed_script_values_do_not_acquire_relative_relocations() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF compiler required");
        return;
    }
    let mut t = TestDir::new();
    fixture(&mut t);
    let loader = loader(&t);
    let lld = t.path("ld.lld");
    make_file_link(bald_bfd_executable(), &lld).unwrap();
    for (script, expected) in [
        ("alias = 0x12345; alias = alias;", Some("0x12345")),
        ("alias = 0x12344; alias = alias + 1;", Some("0x12345")),
        ("alias = 0x12345; other = alias; alias = other;", Some("0x12345")),
        ("alias = value; alias = 0x12344; alias = alias + 1;", Some("0x12345")),
        ("alias = DEFINED(later) ? value : 0x12345; later = 1;", Some("0x12345")),
        ("seed = other; other = seed; seed = 0x12345; alias = other;", Some("0")),
        ("alias = value; alias = alias;", None),
        ("alias = value; other = alias; alias = other;", None),
    ] {
        std::fs::write(t.path("symbols.ld"), script).unwrap();
        for linker in [bald_bfd_executable(), lld.clone()] {
            for threads in ["--threads=1", "--threads=8"] {
                let library = link(&t, &linker, &[threads, "--gc-sections"]);
                output_ok(Command::new(&loader).arg(&library).args(expected), "load reassigned fixed script value");
                assert_eq!(
                    readelf_stdout(&["-rW"], &library).contains("R_X86_64_RELATIVE"),
                    expected.is_none(),
                    "{script}"
                );
            }
        }
    }
}

#[test]
fn provide_does_not_replace_an_earlier_script_definition() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF compiler required");
        return;
    }
    let mut t = TestDir::new();
    fixture(&mut t);
    let loader = loader(&t);
    let lld = t.path("ld.lld");
    make_file_link(bald_bfd_executable(), &lld).unwrap();
    for (script, expected) in [
        ("alias = 0x12345; PROVIDE(alias = value);", Some("0x12345")),
        ("alias = value; PROVIDE(alias = 0x12345);", None),
        ("PROVIDE(alias = 0x12345); PROVIDE(alias = missing);", Some("0x12345")),
        ("alias = 0x12345; PROVIDE_HIDDEN(alias = missing);", Some("0x12345")),
    ] {
        std::fs::write(t.path("symbols.ld"), script).unwrap();
        for linker in [bald_bfd_executable(), lld.clone()] {
            let library = link(&t, &linker, &["--gc-sections"]);
            let mut command = Command::new(&loader);
            command.arg(&library);
            command.args(expected);
            if linker == bald_bfd_executable() && script.contains("PROVIDE_HIDDEN") {
                command.arg("hidden");
            }
            let loaded = command.output().unwrap();
            assert!(
                loaded.status.success(),
                "script={script}, linker={linker:?}, status={:?}: {}",
                loaded.status,
                readelf_stdout(&["-sWrW"], &library)
            );
            assert_eq!(readelf_stdout(&["-rW"], &library).contains("R_X86_64_RELATIVE"), expected.is_none());
        }
    }
}

#[test]
fn provide_identity_is_preserved_in_section_bodies_and_partial_links() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF compiler required");
        return;
    }
    let mut t = TestDir::new();
    fixture(&mut t);
    let loader = loader(&t);
    let lld = t.path("ld.lld");
    make_file_link(bald_bfd_executable(), &lld).unwrap();
    // Full layouts keep read-only, executable and writable pages distinct so
    // glibc can load either personality while these assertions exercise symbols.
    for (script, expected) in [
        (
            "SECTIONS { . = SIZEOF_HEADERS; .text ALIGN(0x1000) : { *(.text) } .dynamic ALIGN(0x1000) : { *(.dynamic) } .data ALIGN(0x1000) : { *(.data) alias = value; PROVIDE(alias = missing); } }",
            None,
        ),
        (
            "SECTIONS { . = SIZEOF_HEADERS; .text ALIGN(0x1000) : { *(.text) } .dynamic ALIGN(0x1000) : { *(.dynamic) } .data ALIGN(0x1000) : { *(.data) PROVIDE(alias = value); PROVIDE(alias = missing); } }",
            None,
        ),
        (
            "SECTIONS { . = SIZEOF_HEADERS; .text ALIGN(0x1000) : { *(.text) } .dynamic ALIGN(0x1000) : { *(.dynamic) } .data ALIGN(0x1000) : { *(.data) alias = ABSOLUTE(0x12345); PROVIDE(alias = missing); } }",
            Some("0x12345"),
        ),
    ] {
        std::fs::write(t.path("symbols.ld"), script).unwrap();
        for linker in [bald_bfd_executable(), lld.clone()] {
            for partial in [false, true] {
                let library = if partial { partial_link(&t, &linker) } else { link(&t, &linker, &[]) };
                output_ok(Command::new(&loader).arg(library).args(expected), "load section-body PROVIDE value");
            }
        }
    }
}

#[test]
fn long_reassignment_histories_remain_fixed_without_recursive_evaluation() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF compiler required");
        return;
    }
    let mut t = TestDir::new();
    fixture(&mut t);
    let loader = loader(&t);
    let script = format!("alias = 0x11345;\n{}", "alias = alias + 1;\n".repeat(4096));
    std::fs::write(t.path("symbols.ld"), script).unwrap();
    let library = link(&t, &bald_bfd_executable(), &["--gc-sections"]);
    output_ok(Command::new(&loader).arg(&library).arg("0x12345"), "load long fixed reassignment history");
    assert!(!readelf_stdout(&["-rW"], &library).contains("R_X86_64_RELATIVE"));
}

#[test]
fn absolute_values_in_section_bodies_do_not_acquire_relative_relocations() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF compiler required");
        return;
    }
    let mut t = TestDir::new();
    fixture(&mut t);
    let loader = loader(&t);
    let lld = t.path("ld.lld");
    make_file_link(bald_bfd_executable(), &lld).unwrap();
    for script in [
        "SECTIONS { .extra : { alias = ABSOLUTE(0x12345); BYTE(0) } } INSERT AFTER .data;",
        "SECTIONS { . = SIZEOF_HEADERS; .text ALIGN(0x1000) : { *(.text) } .dynamic ALIGN(0x1000) : { *(.dynamic) } .data ALIGN(0x1000) : { *(.data) alias = ABSOLUTE(0x12345); } }",
    ] {
        std::fs::write(t.path("symbols.ld"), script).unwrap();
        for linker in [bald_bfd_executable(), lld.clone()] {
            for explicit in [false, true] {
                let library = t.path("library.so");
                let mut command = Command::new(&linker);
                if linker == bald_bfd_executable() {
                    command.args(["-flavor", "ld.bfd"]);
                }
                command
                    .env("BALD_CACHE", "0")
                    .args(["--no-fork", "-shared", "-Bsymbolic", "--strip-all", "-o"])
                    .arg(&library)
                    .args(&t.objects);
                if explicit {
                    command.arg("-T");
                }
                let linked = command.arg(t.path("symbols.ld")).output().unwrap();
                if !explicit && script.contains("INSERT") && linker == bald_bfd_executable() {
                    // GNU treats positional output-section scripts as a
                    // replacement, so there is no default .data to augment.
                    assert!(!linked.status.success());
                    let error = String::from_utf8_lossy(&linked.stderr);
                    assert!(error.contains(".data not found for insert"), "{error}");
                    continue;
                }
                assert!(linked.status.success(), "{command:?}: {}", String::from_utf8_lossy(&linked.stderr));
                output_ok(Command::new(&loader).arg(&library).arg("0x12345"), "load absolute section-body value");
                assert!(!readelf_stdout(&["-rW"], &library).contains("R_X86_64_RELATIVE"));
            }
        }
    }
}

#[test]
fn partial_insert_scripts_emit_their_assigned_symbols() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF compiler required");
        return;
    }
    let mut t = TestDir::new();
    fixture(&mut t);
    let loader = loader(&t);
    let lld = t.path("ld.lld");
    make_file_link(bald_bfd_executable(), &lld).unwrap();
    for script in
        ["alias = 0x12345;", "SECTIONS { .extra : { alias = ABSOLUTE(0x12345); BYTE(0) } } INSERT AFTER .data;"]
    {
        std::fs::write(t.path("symbols.ld"), script).unwrap();
        for linker in [bald_bfd_executable(), lld.clone()] {
            let library = partial_link(&t, &linker);
            output_ok(
                Command::new(&loader).arg(library).arg("0x12345"),
                "load symbol assigned by a partial INSERT script",
            );
        }
    }
}

#[test]
fn inactive_provides_do_not_change_alias_relocation_metadata() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF compiler required");
        return;
    }
    let mut t = TestDir::new();
    fixture(&mut t);
    let loader = loader(&t);
    let lld = t.path("ld.lld");
    make_file_link(bald_bfd_executable(), &lld).unwrap();
    for script in ["PROVIDE(value = 0x12345); alias = value;", "PROVIDE_HIDDEN(value = 0x12345); alias = value;"] {
        std::fs::write(t.path("symbols.ld"), script).unwrap();
        for linker in [bald_bfd_executable(), lld.clone()] {
            let library = link(&t, &linker, &["--gc-sections"]);
            let mut command = Command::new(&loader);
            command.arg(&library);
            if linker != lld && script.contains("PROVIDE_HIDDEN") {
                command.arg("input-hidden");
            }
            output_ok(&mut command, "load alias through ignored PROVIDE of an input definition");
            assert!(readelf_stdout(&["-rW"], &library).contains("R_X86_64_RELATIVE"));
        }
    }
}
