#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use bald_elf64_view::Elf64View;
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use std::process::Command;

#[test]
fn global_section_symbols_still_remap_merge_addends() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "main.s",
        ".text\n.globl _start\n_start:\nmovabs $global_section+7,%rax\n\
         cmpb $116,(%rax)\njne fail\nmov $42,%edi\njmp done\n\
         fail: mov $1,%edi\ndone: mov $60,%eax\nsyscall\n\
         .section .rodata.str1.1,\"aMS\",@progbits,1\n\
         .globl global_section\nglobal_section:\n.asciz \"prefix\"\n.asciz \"target\"\n\
         .section .debug_merge_bounds,\"\",@progbits\n.quad global_section+7\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    // An unusual valid global STT_SECTION must not be mistaken for an
    // ordinary global. Preserve GAS's named relocation while setting its type.
    let mut bytes = std::fs::read(&object).unwrap();
    let info = {
        let view = Elf64View::parse(&bytes).unwrap();
        let symbols = view
            .sections()
            .find(|section| view.section_name(*section) == Some(b".symtab"))
            .unwrap();
        let names = view.section(symbols.link() as usize).unwrap();
        let names = &bytes[names.file_range(bytes.len()).unwrap()];
        let range = symbols.file_range(bytes.len()).unwrap();
        let index = bytes[range.clone()]
            .as_chunks::<24>()
            .0
            .iter()
            .position(|row| {
                let offset = u32::from_le_bytes(row[..4].try_into().unwrap()) as usize;
                names[offset..].starts_with(b"global_section\0")
            })
            .unwrap();
        assert!(index >= symbols.info() as usize);
        range.start + index * 24 + 4
    };
    assert_eq!(bytes[info] >> 4, 1);
    bytes[info] = 0x13; // STB_GLOBAL | STT_SECTION, retaining its original index.
    std::fs::write(&object, bytes).unwrap();
    let lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &lld).unwrap();
    for large in [false, true] {
        let mut source = String::from(
            ".section .rodata.str1.1,\"aMS\",@progbits,1\n.asciz \"target\"\n.asciz \"prefix\"\n",
        );
        if large {
            // Exercise both the ordinary and merge-first relocation loops.
            for index in 0..70_000 {
                source.push_str(&format!(".asciz \"fragment_{index}\"\n"));
            }
        }
        let first = t.obj("first.s", &source, &[]);
        for driver in [bald_executable(), lld.clone()] {
            for threads in ["--threads=1", "--threads=4"] {
                let image = t.path("image");
                output_ok(
                    Command::new(&driver)
                        .env("BALD_CACHE", "off")
                        .args(["--no-fork", threads])
                        .arg(&first)
                        .arg(&object)
                        .arg("-o")
                        .arg(&image),
                    "merge section-symbol link",
                );
                assert_eq!(Command::new(&image).status().unwrap().code(), Some(42));
                let bytes = std::fs::read(&image).unwrap();
                let view = Elf64View::parse(&bytes).unwrap();
                let debug = view
                    .sections()
                    .find(|section| view.section_name(*section) == Some(b".debug_merge_bounds"))
                    .unwrap();
                let value = u64::from_le_bytes(
                    bytes[debug.file_range(bytes.len()).unwrap()]
                        .try_into()
                        .unwrap(),
                );
                let text = view
                    .sections()
                    .find(|section| view.section_name(*section) == Some(b".text"))
                    .unwrap();
                let code = &bytes[text.file_range(bytes.len()).unwrap()];
                assert!(code.starts_with(&[0x48, 0xb8])); // _start's movabs.
                let target = u64::from_le_bytes(code[2..10].try_into().unwrap());
                assert_eq!(value, target);
            }
        }
    }
}
