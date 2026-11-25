#![cfg(target_os = "linux")]
//! Round-34 audit: debug-info output corner cases, checked against GNU ld
//! 2.42 and ld.lld 23 (expected values are theirs).

use std::path::PathBuf;
use std::process::Command;

use bald_test_support_base::bald_executable;

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new(source: &str, as_args: &[&str]) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        std::fs::write(dir.join("a.s"), source).unwrap();
        let out = Command::new("as").args(as_args).args(["a.s", "-o", "a.o"]).current_dir(&dir).output().unwrap();
        assert!(out.status.success(), "as: {}", String::from_utf8_lossy(&out.stderr));
        std::os::unix::fs::symlink(bald_executable(), dir.join("ld")).unwrap();
        Self { _tmp: tmp, dir }
    }

    fn link(&self, args: &[&str]) {
        let out = Command::new(self.dir.join("ld"))
            .arg("--no-fork")
            .arg("a.o")
            .args(args)
            .args(["-o", "out"])
            .current_dir(&self.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert!(out.status.success(), "bald: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// (name, file offset, sh_addralign) of every SHF_COMPRESSED section.
    fn compressed_sections(&self) -> Vec<(String, u64, u64)> {
        let out = Command::new("readelf").args(["-SW", "out"]).current_dir(&self.dir).output().unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        text.lines()
            .filter_map(|line| {
                let line = line.trim_start().strip_prefix('[')?;
                let (_, rest) = line.split_once(']')?;
                let fields: Vec<&str> = rest.split_whitespace().collect();
                // Name Type Address Off Size ES [Flg] Lk Inf Al
                if fields.len() < 10 || !fields[6].contains('C') {
                    return None;
                }
                let offset = u64::from_str_radix(fields[3], 16).unwrap();
                let align = fields[fields.len() - 1].parse().unwrap();
                Some((fields[0].to_owned(), offset, align))
            })
            .collect()
    }
}

/// Severity: wrong-output (GNU personality; compressed section header and
/// placement differ from GNU ld, and the `Elf64_Chdr`/`Elf32_Chdr` sits at a
/// file offset its own alignment does not allow).
///
/// Rule: BFD's `bfd_compress_section_contents` (bfd/compress.c) gives every
/// section it compresses the compression header's alignment, 8 for ELFCLASS64
/// and 4 for ELFCLASS32 (`sh_addralign`), and places it at a file offset with
/// that alignment; `ch_addralign` keeps the uncompressed alignment. GNU ld
/// 2.42 `--compress-debug-sections=zlib` (also `-r`): `.debug_info ... C 0 0 8`
/// at offset 0x10a0. LLD keeps `sh_addralign` 1, which bald's ld.lld mode
/// matches.
///
/// Repro: `printf '.text\n.globl _start\n_start: ret\n.section
/// .debug_aaa,"",@progbits\n.byte 1,2,3\n.section .debug_info,"",@progbits\n.fill
/// 300,1,7\n' > al.s; as al.s -o al.o; ld al.o --compress-debug-sections=zlib`
/// → bald: `.debug_info` at offset 0x1004 with `Al` 1 (GNU: 8, 8-aligned offset);
/// `gcc -m32` objects + `-m elf_i386`: bald `Al` 1 at 0x4067, GNU 4.
///
/// Offender: `crates/bald-output-build/src/lib.rs` `compress_sections` /
/// `apply_compressed_sections` (the output section keeps its original
/// alignment as `sh_addralign` in GNU mode).
#[test]
fn gnu_compressed_debug_sections_take_the_compression_header_alignment() {
    for (as_args, emulation, align) in [(&[][..], "elf_x86_64", 8), (&["--32"][..], "elf_i386", 4)] {
        let case = Case::new(
            ".text\n.globl _start\n_start: ret\n.section .debug_aaa,\"\",@progbits\n.byte 1,2,3\n\
             .section .debug_info,\"\",@progbits\n.fill 300,1,7\n",
            as_args,
        );
        case.link(&["-m", emulation, "--compress-debug-sections=zlib"]);
        let sections = case.compressed_sections();
        assert!(sections.iter().any(|(name, _, _)| name == ".debug_info"), "{emulation}: {sections:?}");
        for (name, offset, section_align) in &sections {
            assert_eq!(*section_align, align, "{emulation}: {name} sh_addralign");
            assert_eq!(offset % align, 0, "{emulation}: {name} file offset {offset:#x}");
        }
    }
}
