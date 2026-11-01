//! Synthetic relocation tables retain their own spans in scripted hosts.
#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use std::process::Command;

fn word(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}
fn sections(bytes: &[u8]) -> Vec<&[u8]> {
    let start = word(bytes, 40) as usize;
    let count = u16::from_le_bytes(bytes[60..62].try_into().unwrap()) as usize;
    (0..count)
        .map(|i| &bytes[start + i * 64..start + (i + 1) * 64])
        .collect()
}
fn kind(s: &[u8]) -> u32 {
    u32::from_le_bytes(s[4..8].try_into().unwrap())
}
fn body<'a>(bytes: &'a [u8], s: &[u8]) -> &'a [u8] {
    let start = word(s, 24) as usize;
    &bytes[start..start + word(s, 32) as usize]
}
fn link(script: &str, lld: bool, extra: &[&str]) -> Vec<u8> {
    let mut t = TestDir::new();
    let obj = t.obj("input.s", ".text\n.globl _start\n_start: call external@PLT\nret\n.section .data.rel.local,\"aw\"\n.balign 8\np: .quad _start\nq: .quad p\nr: .quad external\n", &[]);
    std::fs::write(t.path("s.ld"), script).unwrap();
    let linker = if lld {
        let path = t.path("ld.lld");
        std::os::unix::fs::symlink(bald_executable(), &path).unwrap();
        path
    } else {
        bald_executable()
    };
    let out = Command::new(linker)
        .env("BALD_CACHE", "off")
        .args(["--no-fork", "-shared", "-T"])
        .arg(t.path("s.ld"))
        .args(extra)
        .arg(obj)
        .arg("-o")
        .arg(t.path("out"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::read(t.path("out")).unwrap()
}
#[test]
fn scripted_dynamic_table_spans() {
    if !elf_x86_64_host() {
        return;
    }
    for (lld, host) in [
        (false, ".rela.plt : { *(.data .data.*) *(.rela.plt) }"),
        (false, ".rela.plt : { *(.rela.plt) *(.data .data.*) }"),
        (false, ".rela.dyn : { *(.data .data.*) *(.rela.dyn) }"),
        (false, ".rela.dyn : { *(.rela.data.*) }"),
        (false, ".rela.dyn : { *(.rela.got) }"),
        (true, ".rela.dyn : { *(.rela*) }"),
        (
            true,
            ".rela.dyn : { *(.rela.plt) } .rela.dyn2 : { *(.rela.dyn) }",
        ),
        (
            true,
            ".rela.dyn : { *(.rela.plt) } .rela.plt : { *(.rela.dyn) }",
        ),
        (true, ".rela.dyn : { *(.rela.plt) *(.rela.dyn) }"),
    ] {
        let bytes = link(
            &format!("SECTIONS {{ . = SIZEOF_HEADERS; {host} }}"),
            lld,
            &[],
        );
        let secs = sections(&bytes);
        let dynamic = secs.iter().find(|s| kind(s) == 6).unwrap();
        let entries = body(&bytes, dynamic);
        let tag = |tag| {
            entries
                .chunks_exact(16)
                .find(|e| word(e, 0) == tag)
                .map(|e| word(e, 8))
                .unwrap()
        };
        assert_eq!(tag(2), 24); // One PLT record, regardless of foreign inputs.
        let addr = tag(23);
        let host = secs
            .iter()
            .find(|s| {
                word(s, 16) <= addr
                    && addr < word(s, 16) + word(s, 32)
                    && word(s, 8) & 2 != 0
                    && kind(s) != 8
            })
            .unwrap_or_else(|| panic!("missing PLT span: lld={lld}, {host}, address={addr:x}"));
        let offset = (word(host, 24) + addr - word(host, 16)) as usize;
        assert_eq!(word(&bytes, offset + 8) as u32, 7); // JUMP_SLOT
        let addr = tag(7);
        assert_ne!(addr, 0);
        let host = secs
            .iter()
            .find(|s| {
                word(s, 16) <= addr
                    && addr < word(s, 16) + word(s, 32)
                    && word(s, 8) & 2 != 0
                    && kind(s) != 8
            })
            .unwrap();
        let offset = (word(host, 24) + addr - word(host, 16)) as usize;
        assert_ne!(word(&bytes, offset + 8) as u32, 7); // Dynamic records never alias JMPREL.
    }
}
#[test]
fn info_packed_relocation_tables() {
    if !elf_x86_64_host() {
        return;
    }
    for (input, option, expected) in [
        (".relr.dyn", "--pack-dyn-relocs=relr", 19),
        (".rela.dyn", "--pack-dyn-relocs=android", 0x60000002),
    ] {
        let bytes = link(
            &format!(
                "SECTIONS {{ . = 0x1000; .text : {{ *(.text) }} .data : {{ *(.data .data.*) }} .foo (INFO) : {{ *({input}) }} }}"
            ),
            true,
            &[option],
        );
        let secs = sections(&bytes);
        let section = secs
            .iter()
            .find(|s| kind(s) == expected)
            .expect("packed section type");
        assert_eq!(word(section, 8) & 2, 0);
        let contents = body(&bytes, section);
        assert!(contents.iter().any(|b| *b != 0));
        if expected == 19 {
            assert_eq!(word(section, 56), 8);
        } else {
            assert!(contents.starts_with(b"APS2"));
        }
    }
}
