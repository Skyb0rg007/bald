//! Corrupt cache descriptors must never redirect a valid patch to other bytes.
use bald_test_support_incremental::{compile_asm, fixture, fresh_equal, link};
use std::path::Path;

const ARGS: &[&str] = &[
    "--no-fork",
    "--threads=1",
    "--stats",
    "--incremental",
    "--build-id",
    "-e",
    "_start",
    "edit.o",
];

fn object(dir: &Path, name: &str, source: &str) {
    compile_asm(dir, "x86_64-linux-gnu", name, source);
}

#[test]
fn corrupt_build_id_offset_cannot_redirect_a_patch() {
    let temp = fixture();
    let dir = temp.path();
    let source =
        |value| format!(".text\n.globl _start\n_start:mov ${value},%edi;mov $60,%eax;syscall\n");
    object(dir, "edit", &source(7));
    link(dir, ARGS, false);
    let path = dir.join("cache");
    let mut bytes = std::fs::read(&path).unwrap();
    // The build-ID payload offset lives at byte 88 of the cache header.
    bytes[88] ^= 1;
    std::fs::write(path, bytes).unwrap();
    object(dir, "edit", &source(8));
    let log = link(dir, ARGS, false);
    assert!(!log.contains("patch-link:"), "{log}");
    fresh_equal(dir, ARGS);
}

#[test]
fn corrupt_entry_path_cannot_transfer_an_objects_output_slots() {
    let temp = fixture();
    let dir = temp.path();
    object(
        dir,
        "start",
        ".text\n.globl _start\n_start:mov data_start(%rip),%edi;add data_start+4(%rip),%edi;mov $60,%eax;syscall\n",
    );
    object(dir, "a", ".data\n.weak value\nvalue:.long 7\n");
    object(dir, "b", ".data\n.weak value\nvalue:.long 9\n");
    std::fs::write(
        dir.join("layout.ld"),
        "SECTIONS { . = 0x10000; .text : { *(.text*) } .data : { data_start = .; *(.data) } }",
    )
    .unwrap();
    let args = &[
        "--no-fork",
        "--threads=1",
        "--stats",
        "--incremental",
        "-T",
        "layout.ld",
        "-e",
        "_start",
        "start.o",
        "a.o",
        "b.o",
    ];
    link(dir, args, false);
    let path = dir.join("cache");
    let mut bytes = std::fs::read(&path).unwrap();
    let u64_at = |at| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) as usize;
    let count = u64_at(16);
    // Entries follow the fixed header and 1,026 bucket offsets, at 152 bytes each.
    let mut entries = Vec::new();
    for index in 0..count {
        let at = 216 + 1026 * 8 + index * 152;
        let offset = u64_at(at);
        let len = u32::from_le_bytes(bytes[at + 8..at + 12].try_into().unwrap()) as usize;
        let name = &bytes[offset..offset + len];
        if name == b"a.o" || name == b"b.o" {
            entries.push((at, offset, name.to_vec()));
        }
    }
    assert_eq!(entries.len(), 2);
    let (at, _, _) = entries[1];
    bytes[at..at + 8].copy_from_slice(&(entries[0].1 as u64).to_le_bytes());
    std::fs::write(path, bytes).unwrap();
    let name = std::str::from_utf8(&entries[0].2)
        .unwrap()
        .trim_end_matches(".o");
    object(dir, name, ".data\n.weak value\nvalue:.long 11\n");
    link(dir, args, false);
    fresh_equal(dir, args);
}
