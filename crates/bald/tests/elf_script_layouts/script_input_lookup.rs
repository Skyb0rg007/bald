//! INPUT lookup happens during lexical replay for LLD and remains dialect-specific.
#![cfg(target_os = "linux")]
use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_core::output_ok;
use bald_test_support_base::elf_tools::available;
use bald_test_support_lld::{Flavor, reference_lld};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::Command;

fn symbol_value(output: &Path) -> u64 {
    let symbols = output_ok(Command::new("nm").arg("-P").arg(output), "read selected input symbol");
    String::from_utf8_lossy(&symbols.stdout)
        .lines()
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            (fields.next() == Some("chosen")).then(|| {
                fields.next().unwrap();
                u64::from_str_radix(fields.next().unwrap(), 16).unwrap()
            })
        })
        .expect("selected input defines chosen")
}

#[test]
fn explicit_input_lookup_replays_the_resolved_include_source() {
    if !available("llvm-mc") || !available("nm") {
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let sub = t.path().join("sub");
    let lib = t.path().join("lib");
    let wrong = t.path().join("wrong-cwd");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::create_dir_all(&lib).unwrap();
    std::fs::create_dir_all(&wrong).unwrap();
    for program in ["ld", "ld.lld"] {
        bald_test_support_lld::stage_elf_linker(bald_bfd_executable(), t.path().join(program)).unwrap();
    }
    for name in [b"unique-f330.o".as_slice(), b"unicode\xc3\xa9.o", b"native\xff.o", b"native\xc3.o"] {
        let name = OsStr::from_bytes(name);
        for (directory, value) in [(&sub, 1), (&lib, 2), (&wrong, 3)] {
            let source = directory.join("input.s");
            std::fs::write(&source, format!(".text\n.globl _start, chosen\n_start: ret\n.equ chosen, {value}\n"))
                .unwrap();
            output_ok(
                Command::new("llvm-mc")
                    .args(["-filetype=obj", "-triple", "x86_64-linux-gnu"])
                    .arg(&source)
                    .arg("-o")
                    .arg(directory.join(name)),
                "assemble dialect input lookup fixture",
            );
        }
        let body = [b"INPUT(\"".as_slice(), name.as_bytes(), b"\") SECTIONS { .text : { *(.text) } }"].concat();
        let top = sub.join("layout.ld");
        let child = lib.join(OsStr::from_bytes(b"child-f330-\xff.ld"));
        for included in [false, true] {
            std::fs::write(&top, if included { b"INCLUDE \"child-f330-\xff.ld\"".as_slice() } else { &body }).unwrap();
            std::fs::write(&child, &body).unwrap();
            for program in ["ld", "ld.lld"] {
                for cwd in [t.path(), wrong.as_path()] {
                    let output = t.path().join("out");
                    output_ok(
                        Command::new(t.path().join(program))
                            .args(["--no-fork", "-m", "elf_x86_64", "-L"])
                            .arg(&lib)
                            .arg("-L")
                            .arg(&sub)
                            .args(["-T", "layout.ld"])
                            .arg("-o")
                            .arg(&output)
                            .env("BALD_CACHE", "0")
                            .current_dir(cwd),
                        "link dialect-specific explicit INPUT",
                    );
                    assert_eq!(
                        symbol_value(&output),
                        if program == "ld" {
                            if cwd == wrong { 3 } else { 2 }
                        } else if included {
                            2
                        } else {
                            1
                        },
                        "{program}, included={included}, name={name:?}, cwd={cwd:?}"
                    );
                    if program == "ld.lld" {
                        let reference = t.path().join("reference");
                        output_ok(
                            reference_lld(Flavor::LdLld)
                                .args(["-m", "elf_x86_64", "-L"])
                                .arg(&lib)
                                .arg("-L")
                                .arg(&sub)
                                .args(["-T", "layout.ld", "-o"])
                                .arg(&reference)
                                .current_dir(cwd),
                            "reference LLD explicit INPUT lookup",
                        );
                        assert_eq!(symbol_value(&output), symbol_value(&reference));
                    }
                }
            }
        }
    }
}
