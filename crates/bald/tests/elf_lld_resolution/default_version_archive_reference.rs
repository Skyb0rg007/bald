#![cfg(target_os = "linux")]

use bald_test_support_base::bald_as;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::available;
use bald_test_support_lld::{Flavor, reference_lld};
use std::process::Command;

fn assemble(t: &TestDir, name: &str, source: &str) {
    std::fs::write(t.path(&format!("{name}.s")), source).unwrap();
    output_ok(
        Command::new("clang").current_dir(t.path("")).args(["-c", &format!("{name}.s"), "-o", &format!("{name}.o")]),
        "clang",
    );
}

/// The address the first word of `.data` holds, and `foo`'s address.
fn data_word_and_foo(path: &std::path::Path) -> (String, String) {
    let nm = output_ok(Command::new("llvm-nm").arg(path), "llvm-nm");
    let address = String::from_utf8_lossy(&nm.stdout)
        .lines()
        .find_map(|line| line.strip_suffix(" T foo").map(str::to_owned))
        .expect("foo is defined");
    let dump = output_ok(Command::new("llvm-objdump").args(["-s", "-j", ".data"]).arg(path), "llvm-objdump");
    let text = String::from_utf8_lossy(&dump.stdout).into_owned();
    let row = text.lines().last().unwrap().split_whitespace().collect::<Vec<_>>();
    let bytes: Vec<u8> = (row[1].to_owned() + row[2])
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    (format!("{:016x}", u64::from_le_bytes(bytes.try_into().unwrap())), address)
}

/// LLD drops the default-version suffix of an undefined `foo@@V1` before
/// resolution, so a reference from an extracted archive member binds to the
/// plain `foo` exactly as from a direct object. The archive scan's
/// precomputed name lengths and hashes describe the raw `foo@@V1` spelling
/// and must not be reused for the renamed reference.
#[test]
fn lld_archive_member_default_version_reference_binds_the_plain_name() {
    if !["clang", "llvm-ar", "llvm-nm", "llvm-objdump"].into_iter().all(available) {
        eprintln!("skipping: clang/llvm-ar/llvm-nm/llvm-objdump missing");
        return;
    }
    let t = TestDir::new();
    assemble(&t, "main", ".globl _start, foo\n.text\n_start: call bar\nfoo: ret\n");
    assemble(&t, "member", ".globl bar\n.text\nbar: ret\n.data\n.quad \"foo@@V1\"\n");
    output_ok(Command::new("llvm-ar").current_dir(t.path("")).args(["rcs", "lib.a", "member.o"]), "llvm-ar");
    let ld_lld = bald_as(t.dir.path(), "ld.lld");
    for (inputs, out) in [(["main.o", "member.o"], "direct.out"), (["main.o", "lib.a"], "archive.out")] {
        let mut reference = reference_lld(Flavor::LdLld);
        output_ok(reference.current_dir(t.path("")).args(inputs).args(["-o", &format!("lld.{out}")]), "ld.lld");
        output_ok(
            Command::new(&ld_lld).current_dir(t.path("")).env("BALD_CACHE", "0").args(inputs).args(["-o", out]),
            "bald ld.lld",
        );
        for linked in [format!("lld.{out}"), out.to_owned()] {
            let (word, address) = data_word_and_foo(&t.path(&linked));
            assert_eq!(word, address, "{linked}: the reference binds to foo");
        }
    }
}
