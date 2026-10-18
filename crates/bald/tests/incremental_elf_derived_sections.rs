//! Input names and section types need not describe the output transformation.
use bald_test_support_incremental::{checked, compile, fixture, fresh_equal, link};
use std::process::Command;

#[test]
fn compressed_contributions_are_proved_after_output_name_mapping() {
    for incremental in [false, true] {
        for name in [".debugblob", ".gnu.linkonce.wi.blob", ".payload"] {
            for archive in [false, true] {
                let temp = fixture();
                let dir = temp.path();
                std::fs::write(
                    dir.join("layout.ld"),
                    "SECTIONS { .text : { *(.text) } .debug_blob : { *(.payload) } }",
                )
                .unwrap();
                let mut args = vec![
                    "--no-fork",
                    "--threads=1",
                    "--stats",
                    "--compress-debug-sections=zlib",
                    "-e",
                    "entry",
                    if archive { "libentry.a" } else { "entry.o" },
                ];
                if incremental {
                    args.push("--incremental");
                }
                if name == ".payload" {
                    args.extend(["-T", "layout.ld"]);
                }
                for value in [0, 7, 8, 0, 7] {
                    let mut seed = 17u64;
                    let payload: Vec<_> = (0..4096)
                        .map(|_| {
                            seed ^= seed << 13;
                            seed ^= seed >> 7;
                            seed ^= seed << 17;
                            if value == 0 { seed as u8 } else { value }
                        })
                        .collect();
                    std::fs::write(dir.join("payload"), payload).unwrap();
                    compile(
                        dir,
                        "x86_64-linux-gnu",
                        "entry",
                        &format!(
                            ".text\n.globl entry\nentry: ret\n.section {name},\"\",@progbits\n.incbin \"payload\"\n"
                        ),
                        false,
                    );
                    pack(dir, archive);
                    link(dir, &args, false);
                    fresh_equal(dir, &args);
                    assert!(link(dir, &args, false).contains("null-link"));
                }
                // Loose-object code edits still patch when the derived contribution
                // is unchanged, including with the linker script and legacy name.
                compile(
                    dir,
                    "x86_64-linux-gnu",
                    "entry",
                    &format!(
                        ".text\n.globl entry\nentry: nop\n.section {name},\"\",@progbits\n.incbin \"payload\"\n"
                    ),
                    false,
                );
                pack(dir, archive);
                let log = link(dir, &args, false);
                if !archive {
                    assert!(
                        log.contains("patch-link"),
                        "incremental={incremental} name={name}: {log}"
                    );
                }
                fresh_equal(dir, &args);
            }
        }
    }
}

#[test]
fn gnu_property_payload_edits_rebuild_metadata_even_with_progbits_type() {
    for incremental in [false, true] {
        let temp = fixture();
        let dir = temp.path();
        let mut args = vec![
            "--no-fork",
            "--threads=1",
            "--stats",
            "-e",
            "entry",
            "entry.o",
        ];
        if incremental {
            args.push("--incremental");
        }
        for value in [1, 3, 1] {
            compile(
                dir,
                "x86_64-linux-gnu",
                "entry",
                &format!(
                    ".text\n.globl entry\nentry: ret\n.section .note.gnu.property,\"a\",@note\n.p2align 3\n.long 4,16,5\n.asciz \"GNU\"\n.long 0xc0000002,4,{value},0\n"
                ),
                false,
            );
            // The linker recognizes this metadata by name, independently of
            // sh_type. Keep the file otherwise identical across generations.
            progbits(dir, b".note.gnu.property");
            link(dir, &args, false);
            fresh_equal(dir, &args);
            assert!(link(dir, &args, false).contains("null-link"));
        }
        let bytes = std::fs::read(dir.join("out")).unwrap();
        let view = bald_elf64_view::Elf64View::parse(&bytes).unwrap();
        let section = (0..view.section_count())
            .filter_map(|i| view.section(i))
            .find(|&s| view.section_name(s) == Some(b".note.gnu.property"))
            .unwrap();
        let payload = &bytes[section.file_range(bytes.len()).unwrap()];
        assert_eq!(u32::from_le_bytes(payload[24..28].try_into().unwrap()), 1);
    }
}

fn progbits(dir: &std::path::Path, name: &[u8]) {
    let path = dir.join("entry.o");
    let mut bytes = std::fs::read(&path).unwrap();
    let view = bald_elf64_view::Elf64View::parse(&bytes).unwrap();
    let index = (0..view.section_count())
        .find(|&i| view.section(i).and_then(|s| view.section_name(s)) == Some(name))
        .unwrap();
    let table = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
    bytes[table + index * 64 + 4..table + index * 64 + 8].copy_from_slice(&1u32.to_le_bytes());
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn riscv_attribute_edits_rebuild_metadata_even_with_progbits_type() {
    for incremental in [false, true] {
        let temp = fixture();
        let dir = temp.path();
        std::fs::write(dir.join("entry.s"), ".text\n.globl entry\nentry: ret\n").unwrap();
        let mut args = vec![
            "--no-fork",
            "--threads=1",
            "--stats",
            "-e",
            "entry",
            "entry.o",
        ];
        if incremental {
            args.push("--incremental");
        }
        for arch in ["rv64i", "rv64im", "rv64i"] {
            checked(Command::new("clang").current_dir(dir).args([
                "-target",
                "riscv64-linux-gnu",
                &format!("-march={arch}"),
                "-c",
                "entry.s",
                "-o",
                "entry.o",
            ]));
            progbits(dir, b".riscv.attributes");
            link(dir, &args, false);
            fresh_equal(dir, &args);
            assert!(link(dir, &args, false).contains("null-link"));
        }
    }
}

fn pack(dir: &std::path::Path, archive: bool) {
    if archive {
        checked(
            Command::new("llvm-ar")
                .current_dir(dir)
                .args(["rcs", "libentry.a", "entry.o"]),
        );
    }
}

#[test]
fn gdb_index_ranges_follow_mapped_debug_inputs() {
    for incremental in [false, true] {
        for name in [".gnu.linkonce.wi.unit", ".payload"] {
            let temp = fixture();
            let dir = temp.path();
            std::fs::write(
                dir.join("layout.ld"),
                "SECTIONS { .text : { *(.text) } .debug_info : { *(.payload) } }",
            )
            .unwrap();
            let mut args = vec![
                "--no-fork",
                "--threads=1",
                "--stats",
                "--gdb-index",
                "-e",
                "entry",
                "entry.o",
            ];
            if incremental {
                args.push("--incremental");
            }
            if name == ".payload" {
                args.extend(["-T", "layout.ld"]);
            }
            for (opcode, range) in [("ret", 4), ("ret", 8), ("ret", 4), ("nop", 4)] {
                compile(
                    dir,
                    "x86_64-linux-gnu",
                    "entry",
                    &format!(
                        ".text\n.globl entry\nentry: {opcode}\n.space 16\n\
                     .section .debug_abbrev,\"\",@progbits\n\
                     .byte 1,0x11,0,0x11,1,0x12,6,0,0,0\n\
                     .section {name},\"\",@progbits\n\
                     .long 20\n.short 4\n.long 0\n.byte 8,1\n.quad entry\n.long {range}\n"
                    ),
                    false,
                );
                let log = link(dir, &args, false);
                if opcode == "nop" {
                    assert!(log.contains("patch-link"), "{log}");
                }
                fresh_equal(dir, &args);
                assert!(link(dir, &args, false).contains("null-link"));
                let bytes = std::fs::read(dir.join("out")).unwrap();
                let view = bald_elf64_view::Elf64View::parse(&bytes).unwrap();
                let section = (0..view.section_count())
                    .filter_map(|i| view.section(i))
                    .find(|&s| view.section_name(s) == Some(b".gdb_index"))
                    .unwrap();
                let index = &bytes[section.file_range(bytes.len()).unwrap()];
                let at = u32::from_le_bytes(index[12..16].try_into().unwrap()) as usize;
                let low = u64::from_le_bytes(index[at..at + 8].try_into().unwrap());
                let high = u64::from_le_bytes(index[at + 8..at + 16].try_into().unwrap());
                assert_eq!(high - low, range);
            }
        }
    }
}
