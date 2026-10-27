//! An unpatchable input can still observe another object's symbol sizes.
use bald_test_support_incremental::{checked, compile, fixture, fresh_equal, link};
use std::process::Command;

fn leb(bytes: &mut Vec<u8>, mut value: u64, signed: bool) {
    loop {
        let byte = (value & 127) as u8;
        value >>= 7;
        let done = value == 0 && (!signed || byte & 64 == 0);
        bytes.push(byte | if done { 0 } else { 128 });
        if done {
            break;
        }
    }
}

// Each table in this fixture has one zero-addend relocation. Encode those
// directly so the regression also runs with assemblers predating CREL.
fn compact_relocations(path: &std::path::Path) {
    let mut bytes = std::fs::read(path).unwrap();
    let view = bald_elf64_view::Elf64View::parse(&bytes).unwrap();
    let headers = view.section_table_bytes().as_ptr() as usize - bytes.as_ptr() as usize;
    let mut edits = Vec::new();
    for i in 0..view.section_count() {
        let section = view.section(i).unwrap();
        if section.section_type() != bald_elf_types::SHT_RELA {
            continue;
        }
        let record = &bytes[section.file_range(bytes.len()).unwrap()];
        assert_eq!(record.len(), 24);
        assert_eq!(&record[16..], &[0; 8]);
        let offset = u64::from_le_bytes(record[..8].try_into().unwrap());
        let info = u64::from_le_bytes(record[8..16].try_into().unwrap());
        let mut encoded = vec![8]; // one relocation, no explicit addends
        leb(&mut encoded, (offset << 2) | 3, false);
        leb(&mut encoded, info >> 32, true);
        leb(&mut encoded, info & 0xffff_ffff, true);
        edits.push((headers + i * 64, encoded));
    }
    for (header, encoded) in edits {
        let offset = bytes.len();
        bytes.extend_from_slice(&encoded);
        bytes[header + 4..header + 8].copy_from_slice(&bald_elf_types::SHT_CREL.to_le_bytes());
        bytes[header + 24..header + 32].copy_from_slice(&(offset as u64).to_le_bytes());
        bytes[header + 32..header + 40].copy_from_slice(&(encoded.len() as u64).to_le_bytes());
        bytes[header + 56..header + 64].copy_from_slice(&1u64.to_le_bytes());
    }
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn compressed_inputs_preserve_cross_object_size_dependencies() {
    for (compression, crel) in [
        ("none", false),
        ("none", true),
        ("zlib", false),
        ("zstd", false),
        ("zlib", true),
        ("zstd", true),
    ] {
        for archive in [false, true] {
            for size_reloc in [false, true] {
                let temp = fixture();
                let dir = temp.path();
                compile(
                    dir,
                    "x86_64-linux-gnu",
                    "ref",
                    &format!(
                        ".data\n.globl reference\nreference: .long {}\n\
                         .section .debug_info,\"\",@progbits\n.space 1024\n.quad foo\n",
                        if size_reloc { "foo@SIZE" } else { "7" },
                    ),
                    false,
                );
                if compression != "none" {
                    checked(
                        Command::new("llvm-objcopy")
                            .current_dir(dir)
                            .args([&format!("--compress-debug-sections={compression}"), "ref.o"]),
                    );
                }
                if crel {
                    compact_relocations(&dir.join("ref.o"));
                }
                if archive {
                    checked(
                        Command::new("llvm-ar")
                            .current_dir(dir)
                            .args(["rcs", "libref.a", "ref.o"]),
                    );
                }
                let args = [
                    "--no-fork",
                    "--threads=1",
                    "--stats",
                    "--incremental",
                    "-e",
                    "foo",
                    "-u",
                    "reference",
                    "entry.o",
                    if archive { "libref.a" } else { "ref.o" },
                ];
                for (step, size) in [32, 36, 40, 32].into_iter().enumerate() {
                    compile(
                        dir,
                        "x86_64-linux-gnu",
                        "entry",
                        &format!(
                            ".text\n.globl foo\n.type foo,@function\n\
                             foo: mov ${size},%eax; ret\n.space 64-(.-foo)\n.size foo,{size}\n",
                        ),
                        false,
                    );
                    let log = link(dir, &args, false);
                    fresh_equal(dir, &args);
                    let bytes = std::fs::read(dir.join("out")).unwrap();
                    let view = bald_elf64_view::Elf64View::parse(&bytes).unwrap();
                    let data = (0..view.section_count())
                        .filter_map(|i| view.section(i))
                        .find(|s| {
                            s.section_type() == bald_elf_types::SHT_PROGBITS
                                && s.flags() & bald_elf_types::SHF_WRITE != 0
                        })
                        .unwrap();
                    let range = data.file_range(bytes.len()).unwrap();
                    assert_eq!(
                        u32::from_le_bytes(bytes[range.start..range.start + 4].try_into().unwrap()),
                        if size_reloc { size } else { 7 }
                    );
                    if step > 0 {
                        assert_eq!(log.contains("patch-link:"), !size_reloc, "{log}");
                    }
                    assert!(link(dir, &args, false).contains("null-link:"));
                }
            }
        }
    }
}

#[test]
fn both_size_widths_and_signed_addends_survive_provider_extent_edits() {
    for scheme in ["none", "zlib", "zstd"] {
        let temp = fixture();
        let dir = temp.path();
        compile(
            dir,
            "x86_64-linux-gnu",
            "ref",
            ".data\n.globl reference\nreference: .quad foo@SIZE+7\n.long foo@SIZE-3\n.section .debug_blob,\"\",@progbits\n.space 4096\n",
            false,
        );
        if scheme != "none" {
            checked(
                Command::new("llvm-objcopy")
                    .current_dir(dir)
                    .args([&format!("--compress-debug-sections={scheme}"), "ref.o"]),
            );
        }
        let args = [
            "--no-fork",
            "--threads=1",
            "--stats",
            "--incremental",
            "-e",
            "foo",
            "provider.o",
            "ref.o",
        ];
        // SIZE32 uses signed bounds only in LLD. Preserve the negative-addend
        // extent regression through that frontend, and assert GNU's refusal.
        let lld = dir.join(format!("ld.lld{}", std::env::consts::EXE_SUFFIX));
        bald_test_support_base::fs::make_file_link(bald_test_support_base::bald_executable(), &lld)
            .unwrap();
        let lld_link = |fresh: bool| {
            checked(
                Command::new(&lld)
                    .current_dir(dir)
                    .args(args)
                    .args(["-o", if fresh { "scratch/out" } else { "out" }])
                    .env(
                        "BALD_CACHE",
                        bald_test_support_incremental::cache(dir, fresh),
                    ),
            )
        };
        for size in [8u64, 0, 32, 1, 8] {
            compile(
                dir,
                "x86_64-linux-gnu",
                "provider",
                &format!(
                    ".text\n.globl foo\n.type foo,@function\nfoo: ret\n.space 63\n.size foo,{size}\n"
                ),
                false,
            );
            let gnu = Command::new(bald_test_support_base::bald_executable())
                .current_dir(dir)
                .args(args)
                .args(["-o", "gnu-out"])
                .env("BALD_CACHE", "0")
                .output()
                .unwrap();
            assert_eq!(
                gnu.status.success(),
                size >= 3,
                "size={size}: {}",
                String::from_utf8_lossy(&gnu.stderr)
            );
            if size < 3 {
                assert!(
                    String::from_utf8_lossy(&gnu.stderr)
                        .contains("out of range for R_X86_64_SIZE32")
                );
            }
            lld_link(false);
            lld_link(true);
            assert_eq!(
                std::fs::read(dir.join("out")).unwrap(),
                std::fs::read(dir.join("scratch/out")).unwrap()
            );
            let bytes = std::fs::read(dir.join("out")).unwrap();
            let view = bald_elf64_view::Elf64View::parse(&bytes).unwrap();
            let section = (0..view.section_count())
                .filter_map(|i| view.section(i))
                .find(|s| {
                    s.section_type() == bald_elf_types::SHT_PROGBITS
                        && s.flags() & bald_elf_types::SHF_WRITE != 0
                })
                .unwrap();
            let at = section.file_range(bytes.len()).unwrap().start;
            assert_eq!(
                u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()),
                size + 7
            );
            assert_eq!(
                u32::from_le_bytes(bytes[at + 8..at + 12].try_into().unwrap()),
                (size as u32).wrapping_sub(3)
            );
            assert!(lld_link(false).contains("null-link:"));
        }
    }
}
