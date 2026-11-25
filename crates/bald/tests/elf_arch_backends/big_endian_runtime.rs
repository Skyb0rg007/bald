#![cfg(target_os = "linux")]
//! Audit 34, BERUN (round 13, strict criteria): run-time correctness and
//! linker crashes on the big-endian targets (ppc64 ELFv1 and ELFv2, ppc32,
//! s390x, sparc64, m68k, sh4eb, aarch64_be, armeb BE8) with real compiler
//! output: GCC 13 cross compilers and glibc 2.39 cross sysroots (a
//! freestanding runtime where there is no glibc), large objects (sections of
//! 1 MiB and more, 12,000 `-ffunction-sections` functions, 1,000-member
//! archives), DWARF 5 with `-gz`, C++ exceptions, TLS, merged strings and
//! constants, `-r` outputs linked again, `--gc-sections`/`--icf`,
//! `-z pack-relative-relocs` and shared libraries, linked by GNU ld 2.44,
//! LLD 23.1.1 and both bald personalities, several times each, and run
//! under qemu-user. Each test is a minimized divergence that needs no
//! sysroot.

use bald_test_support_base::bald_executable;
use std::path::PathBuf;
use std::process::{Command, Output};

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        for name in ["ld", "ld.lld"] {
            std::os::unix::fs::symlink(bald_executable(), dir.join(name)).unwrap();
        }
        Self { _tmp: tmp, dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn tool(&self, tool: &str, args: &[&str]) -> Output {
        let out = Command::new(tool).args(args).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "{tool} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        out
    }

    /// Assemble `source` for `triple` with LLVM MC into `name`.o.
    fn asm(&self, triple: &str, name: &str, source: &str) -> String {
        std::fs::write(self.path(&format!("{name}.s")), source).unwrap();
        let obj = format!("{name}.o");
        self.tool("llvm-mc", &["-filetype=obj", "-triple", triple, &format!("{name}.s"), "-o", &obj]);
        obj
    }

    /// bald run as `flavor` (`ld` or `ld.lld`).
    fn run(&self, flavor: &str, args: &[&str]) -> Output {
        Command::new(self.path(flavor)).args(args).current_dir(&self.dir).env("BALD_CACHE", "0").output().unwrap()
    }

    fn link(&self, flavor: &str, args: &[&str]) {
        let out = self.run(flavor, args);
        assert!(out.status.success(), "{flavor} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }
}

/// Severity: crash (debug-build internal-invariant panic). Category B.
///
/// Reference: LLD 23.1.1 `-r` keeps every input section name as its own
/// output section (`.rodata.f0.str1.1`, `.rodata.f1.str1.1`, ...), as
/// GNU ld 2.44 does; both link these objects, and so does bald's GNU mode.
/// GCC's `-fdata-sections` puts each function's string literals in such a
/// per-function `SHF_MERGE|SHF_STRINGS` section, so a `-r` (partial) link
/// of any `-fdata-sections` code base with 256 or more of them and two
/// identical ones (here a 12,000-function ppc64 program, then x86-64)
/// reaches this.
///
/// Repro: 300 sections `.rodata.fN.str1.1` holding the same `"same\0"`;
/// `ld.lld -r` panics `assertion left == right failed` at
/// crates/bald-layout-bin-merge-finish/src/lib.rs:231
/// (`debug_assert_eq!(sec_out[si], sec_out[rep.index()])`).
///
/// Offender: crates/bald-layout-bin-merge-scan/src/lib.rs, the whole-section
/// dedup (`WholeKey`, enabled from 256 merge inputs) keys sections by
/// `output_name(..)` (`.rodata`) rather than by the output section they are
/// placed in, so in ld.lld-mode `-r` it makes `.rodata.f1.str1.1` an alias of
/// `.rodata.f0.str1.1` although they go to different output sections; the
/// alias's fragment offsets are then those of the other output section (a
/// release build skips the assertion and maps `s1` into the wrong section).
/// The test then links the `-r` output and runs it: every string must read
/// back as `same`.
#[test]
fn a34_berun_01_lld_relocatable_identical_merge_strings_in_distinct_sections() {
    let case = Case::new();
    let mut src = String::from(".text\n.globl _start\n_start:\n");
    for i in 0..300 {
        // write(1, sN, 5) for every string
        src.push_str(&format!("mov $1,%eax\nmov $1,%edi\nlea s{i}(%rip),%rsi\nmov $5,%edx\nsyscall\n"));
    }
    src.push_str("mov $60,%eax\nxor %edi,%edi\nsyscall\n");
    for i in 0..300 {
        src.push_str(&format!(".section .rodata.f{i}.str1.1,\"aMS\",@progbits,1\ns{i}: .asciz \"same\\n\"\n"));
    }
    let obj = case.asm("x86_64-linux-gnu", "strings", &src);
    case.link("ld.lld", &["-r", "-o", "partial.o", &obj]);
    // Equal bytes in different output sections are not aliases. A release
    // build used to leave all but the first section empty; a later link of
    // identical strings can conceal that corruption.
    let partial = std::fs::read(case.path("partial.o")).unwrap();
    let view = bald_elf64_view::Elf64View::parse(&partial).unwrap();
    for i in 0..300 {
        let name = format!(".rodata.f{i}.str1.1");
        let section = view.sections().find(|section| view.section_name_eq(*section, name.as_bytes())).unwrap();
        assert_eq!(&partial[section.file_range(partial.len()).unwrap()], b"same\n\0", "{name}");
    }
    case.link("ld.lld", &["-o", "prog", "partial.o"]);
    let out = Command::new(case.path("prog")).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "same\n".repeat(300));
}
