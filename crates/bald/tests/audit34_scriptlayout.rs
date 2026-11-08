#![cfg(target_os = "linux")]
//! Round-34 SCRIPTLAYOUT audit: linker-script layout semantics (placement,
//! segments, LMAs, regions) checked against GNU ld 2.42 and ld.lld 23
//! (expected values are theirs).

use std::path::PathBuf;
use std::process::Command;

use bald_test_support_base::bald_executable;

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new(source: &str, script: &str) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        std::fs::write(dir.join("a.s"), source).unwrap();
        std::fs::write(dir.join("t.ld"), script).unwrap();
        let out = Command::new("as").args(["a.s", "-o", "a.o"]).current_dir(&dir).output().unwrap();
        assert!(out.status.success(), "as: {}", String::from_utf8_lossy(&out.stderr));
        for name in ["ld", "ld.lld"] {
            std::os::unix::fs::symlink(bald_executable(), dir.join(name)).unwrap();
        }
        Self { _tmp: tmp, dir }
    }

    /// Link `a.o` with `-T t.ld` and `args`, run as `linker`.
    fn link(&self, linker: &str, args: &[&str]) {
        let out = Command::new(self.dir.join(linker))
            .arg("--no-fork")
            .args(["a.o", "-T", "t.ld"])
            .args(args)
            .args(["-o", "out"])
            .current_dir(&self.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert!(out.status.success(), "{linker} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn readelf(&self, flag: &str) -> String {
        let out = Command::new("readelf").args([flag, "out"]).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap()
    }

    /// (offset, vaddr, paddr, filesz, memsz) of every PT_LOAD.
    fn loads(&self) -> Vec<[u64; 5]> {
        self.readelf("-lW")
            .lines()
            .filter(|line| line.trim_start().starts_with("LOAD"))
            .map(|line| {
                let fields: Vec<u64> = line
                    .split_whitespace()
                    .skip(1)
                    .take(5)
                    .map(|f| u64::from_str_radix(f.trim_start_matches("0x"), 16).unwrap())
                    .collect();
                fields.try_into().unwrap()
            })
            .collect()
    }

    /// The file offset of output section `name`.
    fn section_offset(&self, name: &str) -> u64 {
        let text = self.readelf("-SW");
        let line = text
            .lines()
            .find(|line| line.split_whitespace().any(|f| f == name))
            .unwrap_or_else(|| panic!("no {name}:\n{text}"));
        let fields: Vec<&str> = line.split(']').nth(1).unwrap().split_whitespace().collect();
        u64::from_str_radix(fields[3], 16).unwrap()
    }
}

/// Severity: wrong-output (hardening lost).
/// Rule (ld.lld 23, `Writer::assignFileOffsets`): with `-z separate-code`
/// (or `-z separate-loadable-segments`) the file offset after the last
/// section of the last executable PT_LOAD is rounded up to the max page
/// size, also under a SECTIONS script, so the pages the R+X LOAD maps from
/// the file hold no non-code bytes. Repro: `ld.lld -z separate-code -T t.ld
/// a.o` with `SECTIONS { . = 0x10000; .text : { *(.text) } .rodata : {
/// *(.rodata) } .data : { *(.data) } }`: LLD puts `.rodata` at file offset
/// 0x2001 (LOAD `0x2001 -> 0x10001`); bald at 0x1001, inside the file page
/// the code LOAD maps executable, so `.rodata`/`.data` bytes are mapped
/// R+X. GNU mode (one RWE LOAD here, as GNU ld) is unaffected.
/// Offender: crates/bald-layout-script-segments/src/lib.rs `layout_retained`
/// (no separate-code file padding for ld.lld; `script_separate_code` in
/// bald-layout-control also cannot tell an explicit `-z separate-code` from
/// LLD's x86 default of `noseparate-code`).
#[test]
fn lld_separate_code_pads_the_file_after_the_code_under_a_script() {
    let case = Case::new(
        ".text\n.globl _start\n_start: nop\n.section .rodata,\"a\"\n.quad 1\n.data\n.quad 2\n",
        "SECTIONS { . = 0x10000; .text : { *(.text) } .rodata : { *(.rodata) } .data : { *(.data) } }\n",
    );
    for flag in ["separate-code", "separate-loadable-segments"] {
        case.link("ld.lld", &["-z", flag]);
        assert_eq!(case.section_offset(".rodata"), 0x2001, "-z {flag}");
        assert_eq!(case.section_offset(".data"), 0x2009, "-z {flag}");
    }
    // Control: LLD's default (noseparate-code) packs them.
    case.link("ld.lld", &[]);
    assert_eq!(case.section_offset(".rodata"), 0x1001);
}

/// Severity: wrong-output (low).
/// Rule (GNU ld 2.42 and ld.lld 23, x86-64): a static executable whose only
/// GOT-flavoured references are TLS ones that become local-exec
/// (`x@gottpoff` relaxed to `mov $x@tpoff`, or a plain `x@tpoff`) needs no
/// GOT: GNU ld creates neither `.got` nor `.got.plt` (nor
/// `_GLOBAL_OFFSET_TABLE_`); LLD removes its empty `.got` before orphan
/// placement, so it does not align `.`. Repro: `-T t.ld` with `SECTIONS { .
/// = 0x10000; .text : { *(.text) } .tdata : { *(.tdata) } .data : { *(.data)
/// } }` and `_start: movq x@gottpoff(%rip), %rax` (`.tdata` 4 bytes at
/// 0x10007): LLD puts `.data` at 0x1000b; bald's ld.lld puts it at 0x10010
/// (an empty linker `.got` orphan, align 8, still aligned the cursor; with
/// `.junk : { *(.got) }` after `.data` bald agrees). GNU mode emits a 24-byte
/// `.got.plt` and `_GLOBAL_OFFSET_TABLE_` (also without a script). A
/// GOTPCRELX reference, for which LLD does keep the empty `.got`, agrees.
/// Offender: linker-made GOT creation for TLS IE/LE relocations
/// (x86-64 relocation scan / synthetic-table sizing), consumed by
/// crates/bald-layout-script-walk (empty backend orphans only restore `.`
/// in GNU mode, `empty_backend_orphan`).
#[test]
fn static_tls_le_references_create_no_got() {
    let case = Case::new(
        ".text\n.globl _start\n_start: movq x@gottpoff(%rip), %rax\n\
         .section .tdata,\"awT\",@progbits\nx: .long 5\n.data\n.quad 3\n",
        "SECTIONS { . = 0x10000; .text : { *(.text) } .tdata : { *(.tdata) } .data : { *(.data) } }\n",
    );
    case.link("ld.lld", &[]);
    assert_eq!(case.section_offset(".data"), 0x100b, "{}", case.readelf("-SW"));
    case.link("ld", &[]);
    let sections = case.readelf("-SW");
    assert!(!sections.contains(".got"), "GNU ld creates no GOT here:\n{sections}");
}
