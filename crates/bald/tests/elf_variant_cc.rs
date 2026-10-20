#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{available, clang_object, readelf_stdout};
use std::path::Path;
use std::process::Command;

fn link(image: &Path, objects: &[&Path], flags: &[&str]) {
    let out = Command::new(bald_executable())
        .env("BALD_CACHE", "off")
        .args(["--no-fork"])
        .args(flags)
        .args(objects)
        .arg("-o")
        .arg(image)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn variant_calling_conventions_merge_references_and_definitions_into_dynsym_and_tags() {
    if !available("clang") {
        eprintln!("skipping: clang required");
        return;
    }
    let t = TestDir::new();
    for (triple, directive, call, attribute, tag) in [
        (
            "aarch64-linux-gnu",
            ".variant_pcs",
            "bl foo",
            "VARIANT_PCS",
            "AARCH64_VARIANT_PCS",
        ),
        (
            "riscv64-linux-gnu",
            ".variant_cc",
            "call foo@plt",
            "VARIANT_CC",
            "RISCV_VARIANT_CC",
        ),
    ] {
        for definition_variant in [false, true] {
            let provider = clang_object(
                &t.path("provider.s"),
                &format!(
                    ".text\n.globl foo\n.type foo,@function\n{}\nfoo: ret\n",
                    if definition_variant {
                        format!("{directive} foo")
                    } else {
                        String::new()
                    }
                ),
                &[&format!("--target={triple}")],
            );
            let caller = clang_object(
                &t.path("caller.s"),
                &format!(
                    ".text\n.globl _start\n_start: {call}\nret\n.globl foo\n.type foo,@function\n{}\n",
                    if definition_variant {
                        String::new()
                    } else {
                        format!("{directive} foo")
                    }
                ),
                &[&format!("--target={triple}")],
            );
            for dso in [false, true] {
                let library = t.path("libvariant.so");
                let target = if dso {
                    link(&library, &[&provider], &["-shared"]);
                    &library
                } else {
                    &provider
                };
                let image = t.path("variant.so");
                link(&image, &[&caller, target], &["-shared"]);
                let symbols = readelf_stdout(&["--dyn-syms", "-W"], &image);
                assert!(
                    symbols
                        .lines()
                        .any(|line| line.contains(" foo") && line.contains(attribute)),
                    "{triple} dso={dso} def={definition_variant}: {symbols}"
                );
                let tags = readelf_stdout(&["-dW"], &image);
                assert!(tags.contains(tag), "{triple}: {tags}");
            }
            // Exporting variant functions alone needs no PLT-runtime tag.
            let export = t.path("export.so");
            link(&export, &[&provider], &["-shared"]);
            assert!(!readelf_stdout(&["-dW"], &export).contains(tag));
        }
    }
}
