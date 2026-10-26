#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use bald_elf64_view::Elf64View;
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use std::collections::HashSet;
use std::process::Command;

#[test]
fn wide_and_deep_gc_frontiers_keep_cycles_and_discard_unreachable_nodes() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let mut source = String::from(
        ".section .text.start,\"ax\",@progbits\n.globl _start\n\
         _start: mov $42,%edi\nmov $60,%eax\nsyscall\n",
    );
    for index in 0..128 {
        source.push_str(&format!(".quad node{index}\n"));
    }
    for index in 0..1024 {
        source.push_str(&format!(
            ".section .text.node{index},\"ax\",@progbits\n.globl node{index}\nnode{index}:\n.quad node0\n.quad node0\n"
        ));
        if index + 128 < 1024 {
            source.push_str(&format!(".quad node{}\n", index + 128));
        }
        if index % 13 == 0 && index + 1 < 1024 {
            source.push_str(&format!(".quad node{}\n", index + 1));
        }
    }
    for index in 0..128 {
        source.push_str(&format!(
            ".section .text.dead{index},\"ax\",@progbits\n.globl dead{index}\ndead{index}: ret\n"
        ));
    }
    source.push_str(".section .note.GNU-stack,\"\",@progbits\n");
    let object = t.obj("graph.s", &source, &[]);
    let lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &lld).unwrap();
    for driver in [bald_executable(), lld] {
        let mut previous = None;
        for threads in ["--threads=1", "--threads=4"] {
            let image = t.path("image");
            output_ok(
                Command::new(&driver)
                    .env("BALD_CACHE", "off")
                    .args(["--no-fork", "--gc-sections", "-e", "_start", threads])
                    .arg(&object)
                    .arg("-o")
                    .arg(&image),
                "GC frontier link",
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
            for index in 0..1024 {
                assert!(names.contains(format!("node{index}").as_bytes()));
            }
            for index in 0..128 {
                assert!(!names.contains(format!("dead{index}").as_bytes()));
            }
            if let Some(previous) = previous {
                assert_eq!(bytes, previous);
            }
            previous = Some(bytes);
        }
    }
}

#[test]
fn an_edge_from_a_dead_section_does_not_suppress_a_live_sections_edge() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "shared-edge.s",
        ".section .text.dead,\"ax\",@progbits\n.globl dead\n\
         dead: call target\ncall target\nret\n\
         .section .text.start,\"ax\",@progbits\n.globl _start\n\
         _start: call target\nmov %eax,%edi\nmov $60,%eax\nsyscall\n\
         .section .text.target,\"ax\",@progbits\n.globl target\n\
         target: mov $42,%eax\nret\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &lld).unwrap();
    for driver in [bald_executable(), lld] {
        let mut previous = None;
        for threads in ["--threads=1", "--threads=4"] {
            let image = t.path("shared-edge");
            output_ok(
                Command::new(&driver)
                    .env("BALD_CACHE", "0")
                    .args(["--no-fork", "--gc-sections", threads, "-o"])
                    .arg(&image)
                    .arg(&object),
                "GC shared-edge link",
            );
            assert_eq!(Command::new(&image).status().unwrap().code(), Some(42));
            let symbols = bald_test_support_base::elf_tools::readelf_stdout(&["-sW"], &image);
            assert!(
                !symbols
                    .lines()
                    .any(|line| line.split_whitespace().last() == Some("dead"))
            );
            assert!(
                symbols
                    .lines()
                    .any(|line| line.split_whitespace().last() == Some("target"))
            );
            let bytes = std::fs::read(image).unwrap();
            if let Some(previous) = previous {
                assert_eq!(bytes, previous);
            }
            previous = Some(bytes);
        }
    }
}
