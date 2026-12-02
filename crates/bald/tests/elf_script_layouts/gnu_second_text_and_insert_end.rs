#![cfg(target_os = "linux")]
use bald_test_support_base::bald_as;
use bald_test_support_base::elf_core::TestDir;
use std::path::{Path, PathBuf};
use std::process::Command;

fn gas(dir: &Path, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, format!("{source}\n.section .note.GNU-stack,\"\",@progbits\n")).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("as").arg(&src).arg("-o").arg(&obj).output().unwrap();
    assert!(out.status.success(), "as: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn link(dir: &Path, script: &str, args: &[&str], object: &Path) -> PathBuf {
    std::fs::write(dir.join("t.ld"), script).unwrap();
    let image = dir.join("t");
    let out = Command::new(bald_as(dir, "ld.bfd"))
        .args(["-flavor", "ld.bfd"])
        .env("BALD_CACHE", "0")
        .args(args)
        .arg(object)
        .arg("-T")
        .arg(dir.join("t.ld"))
        .arg("-o")
        .arg(&image)
        .output()
        .unwrap();
    assert!(out.status.success(), "{script}: {}", String::from_utf8_lossy(&out.stderr));
    image
}

fn readelf(args: &[&str], image: &Path) -> String {
    let out = Command::new("readelf").args(args).arg(image).output().unwrap();
    assert!(out.status.success(), "readelf: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// GNU ld makes only the first `.text` statement its read-only special
/// section: a later `.text` statement is an ordinary one, writable for
/// writable inputs, and the program that stores to them runs.
#[test]
fn a_second_text_statement_keeps_its_inputs_write_permission() {
    let t = TestDir::new();
    let object = gas(
        t.path("").as_path(),
        "w",
        ".text\n.globl _start\n_start:\n movl $7, data1(%rip)\n mov $60, %eax\n xor %edi, %edi\n syscall\n\
         .data\n.globl data1\ndata1: .long 5\n",
    );
    let script = "SECTIONS { . = 0x400000; .text : { *(.text*) } . = ALIGN(0x1000); .text : { *(.data*) } \
                  /DISCARD/ : { *(.note*) } }\n";
    let image = link(t.path("").as_path(), script, &[], &object);
    let headers = readelf(&["-SW"], &image);
    let flags: Vec<&str> = headers
        .lines()
        .filter(|line| line.contains(" .text "))
        .map(|line| line.split_whitespace().rev().nth(3).unwrap())
        .collect();
    assert_eq!(flags, ["AX", "WA"], "{headers}");
    let run = Command::new(&image).output().unwrap();
    assert_eq!(run.status.code(), Some(0), "{headers}");
}

/// A script spliced in by INSERT that reads `_end` before the default
/// script assigns it reads the value the image's `_end` has, aligned to
/// the word as the default script aligns it, with or without a `.bss`.
#[test]
fn an_inserted_read_of_end_is_the_images_end() {
    let t = TestDir::new();
    let dir = t.path("");
    for bss in ["", ".bss\n.zero 5\n"] {
        let object =
            gas(&dir, "q", &format!(".text\n.globl _start\n_start: ret\n.data\nt: .quad 0\nc: .byte 1\n{bss}"));
        for args in [&[][..], &["-pie"]] {
            for place in [".text", ".data", ".bss"] {
                let script = format!("SECTIONS {{ s_end = _end; }} INSERT AFTER {place};\n");
                let image = link(&dir, &script, args, &object);
                let symbols = readelf(&["-sW"], &image);
                let value = |name: &str| {
                    let line = symbols.lines().find(|line| line.ends_with(&format!(" {name}"))).unwrap();
                    line.split_whitespace().nth(1).unwrap().to_owned()
                };
                assert_eq!(value("s_end"), value("_end"), "{script} {args:?} bss={bss:?}");
                assert_eq!(u64::from_str_radix(&value("_end"), 16).unwrap() % 8, 0, "{script}");
            }
        }
    }
}
