//! An image base past the address space, an absurd thread count and
//! relocations in an `EM_NONE` object are errors in both personalities.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;
use std::process::Output;
use std::time::Duration;

fn links() -> Option<AsmLinks> {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs an x86-64 Linux ELF host");
        return None;
    }
    Some(AsmLinks::new())
}

fn run(t: &AsmLinks, linker: &Path, args: &[&str], seconds: u64) -> Output {
    t.run_within(linker, args, "0".as_ref(), Duration::from_secs(seconds))
}

#[test]
fn image_base_past_the_address_space_is_an_error() {
    let Some(t) = links() else { return };
    for name in ["ld.bfd", "ld.lld"] {
        for option in ["--image-base=0xfffffffffffffff0", "-Ttext-segment=0xfffffffffffffff0"] {
            let output = run(&t, &t.bald(name), &["entry.o", "-o", "out", option], 30);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success(), "{name} {option}");
            let named = if name == "ld.lld" && option.starts_with("-T") {
                stderr.split_once("not supported").is_some_and(|(_, after)| after.contains("--image-base"))
            } else {
                ["overflow", "address space", "image base"].iter().any(|word| stderr.contains(word))
            };
            assert!(named, "{name} {option}: {stderr}");
        }
    }
}

#[test]
fn huge_thread_counts_are_rejected() {
    let Some(t) = links() else { return };
    for count in [1_000_000, u64::MAX] {
        for name in ["ld.bfd", "ld.lld"] {
            let output = run(&t, &t.bald(name), &[&format!("--threads={count}"), "entry.o", "-o", "out"], 10);
            assert!(!output.status.success(), "{name} {count}");
            assert!(String::from_utf8_lossy(&output.stderr).contains("--threads"), "{name} {count}");
        }
    }
}

/// `name.o` assembled from `source` with `e_machine` set to `EM_NONE`.
fn em_none(t: &AsmLinks, name: &str, source: &str) -> String {
    let object = t.obj(name, source);
    let mut data = std::fs::read(t.path(&object)).unwrap();
    data[18..20].copy_from_slice(&0u16.to_le_bytes());
    std::fs::write(t.path(&object), data).unwrap();
    object
}

#[test]
fn em_none_object_relocations_are_rejected_but_plain_data_is_kept() {
    let Some(t) = links() else { return };
    let none = em_none(&t, "none", ".data\n.quad datum\n");
    for linker in [reference_lld_path(Flavor::LdLld), t.bald("ld.bfd"), t.bald("ld.lld")] {
        let output = run(&t, &linker, &["--emit-relocs", "entry.o", &none, "-o", "out"], 30);
        assert!(!output.status.success(), "{}", linker.display());
    }
    let none = em_none(&t, "none", ".data\n.quad 123\n");
    let output = run(&t, &t.bald("ld.bfd"), &["--emit-relocs", "entry.o", &none, "-o", "out"], 30);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
}
