//! Local/global string-table names keep exact bytes across copying boundaries.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_elf64_view::Elf64View;
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use std::collections::HashSet;
use std::process::Command;

#[test]
fn local_and_global_names_keep_boundary_lengths_and_terminators() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let mut source =
        String::from(".text\n.globl _start\n_start: mov $42,%edi\nmov $60,%eax\nsyscall\n.data\n");
    let mut expected = Vec::new();
    for length in (1..=80).chain([127, 128, 129, 255, 256, 257, 8191, 8192, 8193]) {
        for (prefix, binding) in [("g", ".globl"), ("l", ".local")] {
            let name = prefix.repeat(length);
            source.push_str(&format!(
                "{binding} {name}\n.type {name},@object\n{name}: .quad 7\n"
            ));
            expected.push(name);
        }
    }
    source.push_str(".section .note.GNU-stack,\"\",@progbits\n");
    let object = t.obj("names.s", &source, &[]);
    let lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &lld).unwrap();
    for driver in [bald_executable(), lld] {
        let mut previous = None;
        for threads in ["--threads=1", "--threads=4"] {
            let image = t.path("names");
            output_ok(
                Command::new(&driver)
                    .env("BALD_CACHE", "0")
                    .args(["--no-fork", threads, "-o"])
                    .arg(&image)
                    .arg(&object),
                "symbol-name boundary link",
            );
            assert_eq!(run(&image).status.code(), Some(42));
            let bytes = std::fs::read(&image).unwrap();
            let view = Elf64View::parse(&bytes).unwrap();
            let symbols = view
                .sections()
                .find(|section| view.section_name(*section) == Some(b".symtab"))
                .unwrap();
            let strings = view.section(symbols.link() as usize).unwrap();
            let strings = &bytes[strings.file_range(bytes.len()).unwrap()];
            let names: HashSet<_> = bytes[symbols.file_range(bytes.len()).unwrap()]
                .as_chunks::<24>()
                .0
                .iter()
                .map(|row| {
                    let start = u32::from_le_bytes(row[..4].try_into().unwrap()) as usize;
                    let rest = &strings[start..];
                    &rest[..rest.iter().position(|&byte| byte == 0).unwrap()]
                })
                .collect();
            for name in &expected {
                assert!(
                    names.contains(name.as_bytes()),
                    "name length {}",
                    name.len()
                );
            }
            if let Some(previous) = previous {
                assert_eq!(bytes, previous);
            }
            previous = Some(bytes);
        }
    }
}
