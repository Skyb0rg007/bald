#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use bald_elf64_view::Elf64View;
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use std::collections::BTreeSet;
use std::process::Command;

#[test]
fn retain_symbols_file_matches_complete_local_names() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "locals.s",
        ".text\n.globl _start, drop_global\n\
         _start: mov $42,%edi\nmov $60,%eax\nsyscall\n\
         drop_global: ret\n\
         .local keep_local, keep_local_suffix, drop_local\n.data\n\
         keep_local: .long 1\nkeep_local_suffix: .long 2\ndrop_local: .long 3\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let keep = t.path("keep");
    std::fs::write(&keep, "_start\nkeep_local\n").unwrap();
    let lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &lld).unwrap();
    for driver in [bald_executable(), lld] {
        let mut previous = None;
        for threads in ["--threads=1", "--threads=4"] {
            let image = t.path("image");
            output_ok(
                Command::new(&driver)
                    .env("BALD_CACHE", "off")
                    .args([
                        "--no-fork",
                        "-e",
                        "_start",
                        threads,
                        "--retain-symbols-file",
                    ])
                    .arg(&keep)
                    .arg(&object)
                    .arg("-o")
                    .arg(&image),
                "retain local symbols",
            );
            assert_eq!(Command::new(&image).status().unwrap().code(), Some(42));
            let bytes = std::fs::read(&image).unwrap();
            let view = Elf64View::parse(&bytes).unwrap();
            let symbols = view
                .sections()
                .find(|section| view.section_name(*section) == Some(b".symtab"))
                .unwrap();
            let strings = view.section(symbols.link() as usize).unwrap();
            let strings = &bytes[strings.file_range(bytes.len()).unwrap()];
            let names: BTreeSet<_> = bytes[symbols.file_range(bytes.len()).unwrap()]
                .as_chunks::<24>()
                .0
                .iter()
                .skip(1)
                // GNU ld can synthesize STT_FILE metadata for retained locals.
                .filter(|row| row[4] & 15 != 4)
                .map(|row| {
                    let start = u32::from_le_bytes(row[..4].try_into().unwrap()) as usize;
                    let rest = &strings[start..];
                    &rest[..rest.iter().position(|&byte| byte == 0).unwrap()]
                })
                .collect();
            assert_eq!(names, BTreeSet::from([b"_start".as_slice(), b"keep_local"]));
            if let Some(previous) = previous {
                assert_eq!(bytes, previous);
            }
            previous = Some(bytes);
        }
    }
}
