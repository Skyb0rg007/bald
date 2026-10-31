#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use std::process::Command;

fn check(source: &str, script: &str, flags: &[&str]) -> Vec<u8> {
    let mut t = TestDir::new();
    let object = t.obj("input.s", source, &[]);
    std::fs::write(t.path("script.ld"), script).unwrap();
    let exe = if flags.is_empty() {
        bald_executable()
    } else {
        let exe = t.path("ld.lld");
        std::os::unix::fs::symlink(bald_executable(), &exe).unwrap();
        exe
    };
    let output = Command::new(exe)
        .env("BALD_CACHE", "off")
        .args(["--no-fork", "-T"])
        .arg(t.path("script.ld"))
        .args([] as [&str; 0])
        .arg(object)
        .arg("-o")
        .arg(t.path("image"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    std::fs::read(t.path("image")).unwrap()
}
fn u64_at(b: &[u8], n: usize) -> u64 {
    u64::from_le_bytes(b[n..n + 8].try_into().unwrap())
}
fn section(image: &[u8], name: &[u8]) -> (u64, u64) {
    let start = u64_at(image, 40) as usize;
    let count = u16::from_le_bytes(image[60..62].try_into().unwrap()) as usize;
    let strings = u16::from_le_bytes(image[62..64].try_into().unwrap()) as usize;
    let names = u64_at(image, start + strings * 64 + 24) as usize;
    for index in 0..count {
        let at = start + index * 64;
        let offset = u32::from_le_bytes(image[at..at + 4].try_into().unwrap()) as usize;
        let end = image[names + offset..]
            .iter()
            .position(|&b| b == 0)
            .unwrap();
        if &image[names + offset..names + offset + end] == name {
            return (u64_at(image, at + 16), u64_at(image, at + 32));
        }
    }
    panic!("missing section");
}
fn segments(b: &[u8]) -> Vec<(u32, u64, u64, u64, u64)> {
    let at = u64_at(b, 32) as usize;
    let count = u16::from_le_bytes(b[56..58].try_into().unwrap());
    (0..usize::from(count))
        .map(|i| {
            let p = at + i * 56;
            (
                u32::from_le_bytes(b[p..p + 4].try_into().unwrap()),
                u64_at(b, p + 16),
                u64_at(b, p + 32),
                u64_at(b, p + 40),
                u64_at(b, p + 48),
            )
        })
        .collect()
}
#[test]
fn nobits_data_expressions_are_not_evaluated() {
    if !elf_x86_64_host() {
        return;
    }
    for kind in ["(NOLOAD)", ""] {
        check(
            ".globl _start\n_start: ret\n.section .mybss,\"aw\",@nobits\n.zero 8\n",
            &format!(
                "SECTIONS {{ . = 0x10000; .text : {{ *(.text) }} .mybss {kind} : {{ QUAD(.) *(.mybss) }} }}"
            ),
            &["--flavor=ld.lld"],
        );
    }
}
#[test]
fn tls_header_alignment_survives_subalign() {
    if !elf_x86_64_host() {
        return;
    }
    let b = check(
        ".globl _start\n_start: ret\n.section .tdata,\"awT\",@progbits\n.quad 1\n.section .tbss,\"awT\",@nobits\n.zero 8\n",
        "SECTIONS { . = 0x10000; .text : { *(.text) } .tdata : { *(.tdata) } .tbss : ALIGN(4096) SUBALIGN(32) { *(.tbss) } }",
        &[],
    );
    let tls = segments(&b).into_iter().find(|p| p.0 == 7).unwrap();
    assert_eq!(tls.1 % 4096, 0);
    assert_eq!(tls.4, 4096);
}
#[test]
fn relro_crossing_loads_does_not_extend_the_first_load() {
    if !elf_x86_64_host() {
        return;
    }
    let b = check(
        ".globl _start\n_start: ret\n.section .init_array,\"aw\",@init_array\n.quad 0\n.section .data.rel.ro,\"aw\"\n.quad 42\n.data\n.quad 4\n",
        "SECTIONS { . = 0x400000; .text : { *(.text) } . = ALIGN(4096); .init_array : { *(.init_array) } .data.rel.ro : AT(0x500000) { *(.data.rel.ro) } . = ALIGN(4096); .data : { *(.data) } }",
        &["--flavor=ld.lld"],
    );
    let ps = segments(&b);
    let rr = ps.iter().find(|p| p.0 == 0x6474e552).unwrap();
    assert_eq!((rr.2, rr.3), (16, 16));
    let first = ps.iter().find(|p| p.0 == 1 && p.1 == rr.1).unwrap();
    assert_eq!(first.3, 8);
}
#[test]
fn overlay_memory_load_cursor_continues() {
    if !elf_x86_64_host() {
        return;
    }
    let source = ".globl _start\n_start: ret\n.data\n.quad 1\n.section .ov1,\"aw\"\n.quad 2,3\n.section .ov2,\"aw\"\n.long 4\n.section .d2,\"aw\"\n.quad 5\n";
    let memory = "MEMORY { ROM (rx) : ORIGIN = 0x400000, LENGTH = 0x100000\n RAM (rwx) : ORIGIN = 0x800000, LENGTH = 0x100000 }\n";
    check(
        source,
        &format!(
            "{memory} SECTIONS {{ .text : {{ *(.text) }} > ROM .data : {{ *(.data) }} > RAM OVERLAY 0x880000 : AT(0x4f0000) {{ .ov1 {{ *(.ov1) }} .ov2 {{ *(.ov2) }} }} .d2 : {{ *(.d2) }} }}"
        ),
        &["lld"],
    );
    check(
        source,
        &format!(
            "{memory} SECTIONS {{ .text : {{ *(.text) }} > ROM .data : {{ *(.data) }} > RAM AT> ROM OVERLAY : {{ .ov1 {{ *(.ov1) }} .ov2 {{ *(.ov2) }} }} > RAM .d2 : {{ *(.d2) }} > RAM AT> ROM }}"
        ),
        &[],
    );
}
#[test]
fn generated_relocations_follow_script_prefix() {
    if !elf_x86_64_host() {
        return;
    }
    for (prefix, address, padding) in [
        ("QUAD(0)", "ALIGN(16)", 8),
        (". = ALIGN(16);", "ALIGN(16)", 0),
        (". = ALIGN(16);", "0x20018", 8),
    ] {
        let mut t = TestDir::new();
        let obj = t.obj(
            "rela.s",
            ".globl _start\n_start: ret\n.data\n.quad _start,_start\n",
            &[],
        );
        for lld in [false, true] {
            let exe = if lld {
                let p = t.path("ld.lld");
                if !p.exists() {
                    std::os::unix::fs::symlink(bald_executable(), &p).unwrap();
                }
                p
            } else {
                bald_executable()
            };
            std::fs::write(t.path("rela.ld"),format!("SECTIONS {{ . = 0x10000; .text : {{ *(.text) }} .data : {{ *(.data) }} .rela.dyn {address} : {{ {prefix} *(.rela.*) }} .dynsym ALIGN(16) : {{ . = ALIGN(16); *(.dynsym) }} }}")).unwrap();
            let out = Command::new(exe)
                .args(["--no-fork", "-pie", "-T"])
                .arg(t.path("rela.ld"))
                .arg(&obj)
                .arg("-o")
                .arg(t.path("image"))
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            let out = Command::new("readelf")
                .arg("-dW")
                .arg(t.path("image"))
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            let image = std::fs::read(t.path("image")).unwrap();
            let rela = section(&image, b".rela.dyn");
            let expected = rela.0 + padding;
            let address = text
                .lines()
                .find(|line| line.contains("(RELA)"))
                .unwrap()
                .split_whitespace()
                .last()
                .unwrap()
                .trim_start_matches("0x");
            assert_eq!(u64::from_str_radix(address, 16).unwrap(), expected);
            assert_eq!(section(&image, b".dynsym").1, 24);

            assert!(
                text.lines()
                    .any(|l| l.contains("(RELASZ)") && l.contains("48 (bytes)")),
                "{text}"
            );
        }
    }
}
