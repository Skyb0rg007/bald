#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use bald_elf64_view::Elf64View;
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use std::collections::HashMap;
use std::process::Command;

#[test]
fn large_discarded_groups_preserve_debug_twins_without_blocking_the_writer_pool() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let mut root = String::from(
        ".text\n.globl _start\n_start: call f0\nmov %eax,%edi\nmov $60,%eax\nsyscall\n",
    );
    let mut groups = String::new();
    for index in 0..512 {
        root.push_str(&format!(
            ".section .debug_piece_{index},\"\",@progbits\n.quad 0\n"
        ));
        groups.push_str(&format!(
            ".section .text.f{index},\"axG\",@progbits,f{index},comdat\n\
             .globl f{index}\nf{index}: .Lfn{index}: mov $42,%eax\nret\n\
             .section .debug_piece_{index},\"G\",@progbits,f{index},comdat\n\
             .Lpiece{index}: .quad 42\n\
             .section .debug_refs,\"\",@progbits\n.quad .Lfn{index}, .Lpiece{index}\n"
        ));
    }
    root.push_str(".section .note.GNU-stack,\"\",@progbits\n");
    groups.push_str(".section .note.GNU-stack,\"\",@progbits\n");
    let root = t.obj("root.s", &root, &[]);
    let template = t.obj("groups.s", &groups, &[]);
    let copies: Vec<_> = (0..32)
        .map(|index| {
            let path = t.path(&format!("copy{index}.o"));
            std::fs::copy(&template, &path).unwrap();
            path
        })
        .collect();
    let lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &lld).unwrap();
    for (driver, gnu) in [(bald_executable(), true), (lld, false)] {
        let mut previous = None;
        for threads in ["--threads=1", "--threads=4"] {
            let image = t.path("image");
            if image.exists() {
                std::fs::remove_file(&image).unwrap();
            }
            output_ok(
                Command::new(&driver)
                    .env("BALD_CACHE", "off")
                    .args(["--no-fork", threads, "--build-id=none"])
                    .arg(&root)
                    .args(&copies)
                    .arg("-o")
                    .arg(&image),
                "debug twin link",
            );
            assert_eq!(Command::new(&image).status().unwrap().code(), Some(42));
            let bytes = std::fs::read(&image).unwrap();
            let view = Elf64View::parse(&bytes).unwrap();
            let symtab = view
                .sections()
                .find(|section| view.section_name(*section) == Some(b".symtab"))
                .unwrap();
            let names = view.section(symtab.link() as usize).unwrap();
            let names = &bytes[names.file_range(bytes.len()).unwrap()];
            let symbols: HashMap<_, _> = bytes[symtab.file_range(bytes.len()).unwrap()]
                .as_chunks::<24>()
                .0
                .iter()
                .map(|row| {
                    let offset = u32::from_le_bytes(row[..4].try_into().unwrap()) as usize;
                    let name = &names[offset..];
                    let end = name.iter().position(|&byte| byte == 0).unwrap();
                    (
                        &name[..end],
                        u64::from_le_bytes(row[8..16].try_into().unwrap()),
                    )
                })
                .collect();
            let refs = view
                .sections()
                .find(|section| view.section_name(*section) == Some(b".debug_refs"))
                .unwrap();
            let refs = &bytes[refs.file_range(bytes.len()).unwrap()];
            assert_eq!(refs.len(), 32 * 512 * 16);
            for (index, pair) in refs.as_chunks::<16>().0.iter().enumerate() {
                let function = u64::from_le_bytes(pair[..8].try_into().unwrap());
                let piece = u64::from_le_bytes(pair[8..].try_into().unwrap());
                assert_eq!(piece, 8, "debug member {index}");
                let name = format!("f{}", index % 512);
                let target = symbols[name.as_bytes()];
                if gnu || index < 512 {
                    assert_eq!(function, target);
                } else {
                    assert_ne!(function, target);
                }
            }
            if let Some(previous) = previous {
                assert_eq!(bytes, previous);
            }
            previous = Some(bytes);
        }
    }
}
