//! Script expression values, their section identity and the loader's view of
//! them agree with GNU ld 2.44 and LLD, fresh and retained.

use bald_test_support_base::elf_core::{elf_x86_64_host, output_ok};
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::{gnu_ld, have};
use std::path::{Path, PathBuf};
use std::process::Command;

fn ready() -> bool {
    if !elf_x86_64_host() || !have(&["clang"]) {
        eprintln!("skipping: needs clang on an x86-64 Linux ELF host");
        return false;
    }
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return false;
    }
    true
}

/// (reference, bald) for GNU ld and LLD.
fn pairs(t: &AsmLinks) -> [(PathBuf, PathBuf); 2] {
    let [gnu, lld, bald_gnu, bald_lld] = t.gnu_lld_and_bald();
    [(gnu, bald_gnu), (lld, bald_lld)]
}

fn start(t: &AsmLinks) -> String {
    t.obj("start", ".text\n.globl _start\n_start:ret\n")
}

/// The value of `symbol` and the name of its section (`ABS` for an
/// absolute one) when `output` linked.
fn located(t: &AsmLinks, linker: &Path, output: &str, args: &[&str], symbol: &str) -> Option<(u64, String)> {
    t.link_to(linker, output, args, false).status.success().then(|| {
        let image = Image::read(&t.path(output));
        let record = image.symbol_record(symbol);
        (record.value, image.section_name(record.shndx).to_owned())
    })
}

#[test]
fn arithmetic_forms_match_references_and_survive_retained_dialect_changes() {
    if !ready() {
        return;
    }
    let t = AsmLinks::new();
    let obj = start(&t);
    for expression in [
        "(-7)/3",
        "(-7)%3",
        "(-7)<3",
        "(-7)>3",
        "(-7)>>3",
        "(-7)<<3",
        "1<<64",
        "1<<65",
        "(-1)>>64",
        "0 && (1/0)",
        "1 || (1/0)",
        "1 ? 5 : (1/0)",
        "0 ? (1/0) : 7",
        "(1/0)",
        "1<<(-1)",
    ] {
        let deferred = expression.replace("(-7)", "left").replace('3', "right").replace('/', " / ").replace('%', " % ");
        for text in [expression, &deferred] {
            t.write(
                "arithmetic.ld",
                &format!("SECTIONS {{ .text 0x400000 : {{ *(.text) }} left = -7; right = 3; value = {text}; }}"),
            );
            for (reference, bald) in pairs(&t) {
                let args = ["-T", "arithmetic.ld", &obj];
                let expected = t.link_to(&reference, "reference", &args, false);
                let actual = t.link_to(&bald, "candidate", &args, false);
                assert_eq!(
                    actual.status.success(),
                    expected.status.success(),
                    "{text} {}: {}{}",
                    bald.display(),
                    String::from_utf8_lossy(&actual.stderr),
                    String::from_utf8_lossy(&expected.stderr)
                );
                if expected.status.success() {
                    let value = |output: &str| Image::read(&t.path(output)).symbol("value");
                    assert_eq!(value("candidate"), value("reference"), "{text} {}", bald.display());
                }
            }
        }
    }
    t.write("dialect.ld", "SECTIONS { .text 0x400000 : { *(.text) } left = -7; value = left / 3; }");
    let [gnu, lld] = pairs(&t);
    for (reference, bald) in [&gnu, &gnu, &lld, &lld, &gnu, &lld] {
        t.link_to_ok(bald, "retained", &["-T", "dialect.ld", "--stats", &obj], true);
        t.link_to_ok(reference, "reference", &["-T", "dialect.ld", &obj], false);
        let value = |output: &str| Image::read(&t.path(output)).symbol("value");
        assert_eq!(value("retained"), value("reference"), "{}", bald.display());
    }
}

#[test]
fn section_relative_arithmetic_keeps_value_and_section_identity() {
    if !ready() {
        return;
    }
    let t = AsmLinks::new();
    let obj = start(&t);
    for expression in [
        "left / 3",
        "ABSOLUTE(left) / 3",
        "right - left",
        "left < right",
        "left >> 3",
        "0 ? left / 0 : right",
        "left ? right : (1 / 0)",
        "5",
        "-left",
        "~left",
        "!left",
        "left * 3",
        "left % 3",
        "left + 5",
        "5 + left",
        "left - 5",
        "left - right",
        "left & 255",
        "left | 255",
        "left ^ 255",
        "left + right",
        "MIN(left, right)",
        "MAX(left, right)",
        "ALIGN(left, 16)",
        "ALIGN(16)",
    ] {
        t.write(
            "relative.ld",
            &format!(
                "SECTIONS {{ .text 0x400000 : {{ *(.text) }} .data 0x800000 : {{ \
                 left = .; BYTE(1); . = ALIGN(8); right = .; value = {expression}; }} }}"
            ),
        );
        for (reference, bald) in pairs(&t) {
            let args = ["-T", "relative.ld", &obj];
            assert_eq!(
                located(&t, &bald, "candidate", &args, "value"),
                located(&t, &reference, "reference", &args, "value"),
                "{expression} {}",
                bald.display()
            );
        }
    }
}

const LOADER: &str = r#"#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv) {
  void *library = dlopen(argv[1], RTLD_NOW);
  if (!library) { printf("error %s\n", dlerror()); return 0; }
  size_t (*probe)(void) = (size_t (*)(void))dlsym(library, "f224_probe");
  if (!probe) return 1;
  printf("%zu %zu\n", probe(), (size_t)probe - (size_t)strtoull(argv[2], 0, 10));
  return 0;
}
"#;

/// A shared library's script-defined `f224_value` keeps the reference's value
/// and section, warm or fresh, and the system loader resolves it to the same
/// outcome.
#[test]
fn builtin_address_values_keep_dynamic_symbol_bases() {
    if !ready() {
        return;
    }
    let t = AsmLinks::new();
    t.write("loader.c", LOADER);
    output_ok(Command::new("clang").current_dir(t.path("")).args(["loader.c", "-ldl", "-o", "loader"]), "clang");
    let obj = t.compile(
        "clang",
        "builtin.c",
        &["-fPIC"],
        "typedef __UINTPTR_TYPE__ U; extern char f224_value; U f224_probe(void){return (U)&f224_value;}",
    );
    let mut loads = 0;
    for expression in [
        "ORIGIN(RAM)",
        "SEGMENT_START(\"text-segment\", 0x70000)",
        "SEGMENT_START(\"unknown\", .)",
        "SEGMENT_START(\"unknown\", left)",
        "SEGMENT_START(\"unknown\", ABSOLUTE(.))",
        "SEGMENT_START(\"unknown\", 4)",
        "SEGMENT_START(\"unknown\", ADDR(.text))",
        "SEGMENT_START(\"unknown\", LOADADDR(.text))",
        "ORIGIN(RAM) + left",
        "SEGMENT_START(\"unknown\", left + 5)",
    ] {
        t.write(
            "builtins.ld",
            &format!(
                "MEMORY {{ RAM (rwx) : ORIGIN = 0x1000, LENGTH = 0x1000000 }} \
                 SECTIONS {{ .text 0x400000 : {{ *(.text) }} .data 0x800000 : {{ \
                 left = .; f224_value = {expression}; BYTE(1); }} }}"
            ),
        );
        for (reference, bald) in pairs(&t) {
            let mut expected = None;
            let mut expected_runtime = None;
            for (linker, output, warm) in
                [(&reference, "builtins", false), (&bald, "builtins-warm", true), (&bald, "builtins-warm", true)]
            {
                t.link_to_ok(linker, output, &["-shared", "-T", "builtins.ld", &obj], warm);
                let image = Image::read(&t.path(output));
                let symbol = image.symbol_record("f224_value");
                let section = image.section_name(symbol.shndx).to_owned();
                let actual = (symbol.value, section.clone());
                assert_eq!(
                    expected.get_or_insert_with(|| actual.clone()),
                    &actual,
                    "{expression} {}",
                    linker.display()
                );
                loads += 1;
                let loaded = format!("loaded-{loads}.so");
                std::fs::copy(t.path(output), t.path(&loaded)).unwrap();
                let probe = image.symbol("f224_probe").to_string();
                let run = Command::new(t.path("loader")).arg(t.path(&loaded)).arg(probe).output().unwrap();
                assert!(run.status.success(), "DSO probe exited {:?}", run.status.code());
                let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
                let outcome = if let Some(error) = stdout.strip_prefix("error ") {
                    // glibc declines a zero-valued, non-ABS definition.
                    // Match the reference loader outcome; other loaders
                    // may resolve it, so this is not a blanket skip.
                    assert_eq!(symbol.value, 0, "{expression}");
                    assert_ne!(section, "ABS", "{expression}");
                    assert!(error.contains("undefined symbol: f224_value"), "{error}");
                    "unresolved-zero-relative"
                } else {
                    let [value, bias] =
                        [0, 1].map(|n| stdout.split_whitespace().nth(n).unwrap().parse::<u64>().unwrap());
                    let base = if section == "ABS" { 0 } else { bias };
                    assert_eq!(value, symbol.value.wrapping_add(base), "{expression} {}", linker.display());
                    "resolved"
                };
                assert_eq!(*expected_runtime.get_or_insert(outcome), outcome, "{expression} {}", linker.display());
            }
        }
    }
}
