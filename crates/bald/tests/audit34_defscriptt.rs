#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Round-34 audit (round 12, strict criteria): GNU ld's own default scripts
//! (`ld --verbose`) fed back with `-T`, tweaked (an extra `KEEP` output
//! section, a moved `.rodata`, an `INSERT` fragment), and compared with the
//! no-`-T` link and with GNU ld 2.44 / 2.42, by running the programs and by
//! the values of the script-defined symbols (`_edata`, `__bss_start`,
//! `_end`, ...). Programs here are freestanding (`_start` exits with a
//! status), so they run natively or under qemu-user without a sysroot.

use bald_test_support_base::bald_executable;
use std::path::PathBuf;
use std::process::Command;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        Self { _tmp: tmp, dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Assemble `source` for `triple` with LLVM MC into `name`.o.
    fn asm(&self, triple: &str, name: &str, source: &str) -> String {
        std::fs::write(self.path(&format!("{name}.s")), source).unwrap();
        let obj = format!("{name}.o");
        let out = Command::new("llvm-mc")
            .args(["-filetype=obj", "-triple", triple, &format!("{name}.s"), "-o", &obj])
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
        obj
    }

    /// Link with bald in its GNU personality.
    fn link(&self, args: &[&str]) {
        let out =
            Command::new(bald_executable()).args(args).current_dir(&self.dir).env("BALD_CACHE", "0").output().unwrap();
        assert!(out.status.success(), "bald {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// Exit status of `image`, run directly or under `qemu`.
    fn exit_status(&self, qemu: Option<&str>, image: &str) -> i32 {
        let mut command = match qemu {
            Some(qemu) => {
                let mut command = Command::new(qemu);
                command.arg(self.path(image));
                command
            }
            None => Command::new(self.path(image)),
        };
        command.current_dir(&self.dir).output().unwrap().status.code().unwrap_or(-1)
    }

    fn sections(&self, image: &str) -> String {
        let out = Command::new("readelf").args(["-SW", "-sW"]).arg(self.path(image)).output().unwrap();
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|line| {
                ["sdata", "sbss", ".bss", ".data", "_edata", "__bss_start", " _end"].iter().any(|k| line.contains(k))
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// LoongArch64: exit status bit 0 if `small_bss` (in `.sbss`) lies below
/// `__bss_start`, bit 1 if it ends past `_end`.
const LOONGARCH_SBSS_IN_BSS_RANGE: &str = "\
\t.text
\t.globl\t_start
_start:
\tla.pcrel\t$t0, small_bss
\tla.pcrel\t$t1, __bss_start
\tla.pcrel\t$t2, _end
\tsltu\t$a0, $t0, $t1
\taddi.d\t$t0, $t0, 4
\tsltu\t$t3, $t2, $t0
\tslli.d\t$t3, $t3, 1
\tor\t$a0, $a0, $t3
\tori\t$a7, $zero, 93
\tsyscall\t0
\t.section .sbss,\"aw\",@nobits
\t.p2align 2
small_bss:\t.zero 4
\t.bss
\t.p2align 3
big_bss:\t.zero 16
";

/// ppc32: the same check as [`LOONGARCH_SBSS_IN_BSS_RANGE`].
const PPC32_SBSS_IN_BSS_RANGE: &str = "\
\t.text
\t.globl\t_start
_start:
\tlis\t5, small_bss@ha
\taddi\t5, 5, small_bss@l
\tlis\t6, __bss_start@ha
\taddi\t6, 6, __bss_start@l
\tlis\t7, _end@ha
\taddi\t7, 7, _end@l
\tli\t3, 0
\tcmplw\t5, 6
\tbge\t1f
\tori\t3, 3, 1
1:\taddi\t5, 5, 4
\tcmplw\t5, 7
\tble\t2f
\tori\t3, 3, 2
2:\tli\t0, 1
\tsc
\t.section .sbss,\"aw\",@nobits
\t.p2align 2
small_bss:\t.zero 4
\t.bss
\t.p2align 3
big_bss:\t.zero 16
";

/// Severity: wrong-output (run time: zero-initialised small data lies
/// outside `[__bss_start, _end)`). Category A.
///
/// Reference rule: GNU ld 2.44's default scripts for LoongArch
/// (`elf64loongarch`), ppc32 (`elf32ppclinux`) and SH-4 (`shlelf_linux`)
/// read `_edata = .; ... __bss_start = .; .sbss : { ... } .bss : { ... }`,
/// exactly like RISC-V's: `__bss_start` is the start of `.sbss`, so the
/// small BSS is inside the range a start-up routine, a garbage collector
/// scanning roots, or a "reset all zero-initialised state" routine walks.
/// bald's built-in GNU layout (no `-T`) puts `.sbss` in front of `.bss`
/// as GNU does, but takes `__bss_start` from `.bss` on every target except
/// RISC-V, so `small_bss` lies below `__bss_start`.
///
/// Repro: `ld -static -o a.out start.o` of the freestanding programs
/// above (one 4-byte `.sbss` object, 16 bytes of `.bss`); the program
/// exits 1 when `&small_bss < __bss_start`. GNU ld 2.44 (`loongarch64-
/// linux-gnu-ld`, `powerpc-linux-gnu-ld`): exit 0 (`__bss_start` ==
/// `.sbss`); bald: exit 1 under qemu-loongarch64 and qemu-ppc. The same
/// happens in glibc programs (a C program with
/// `__attribute__((section(".sbss"))) int x;` that clears
/// `[__bss_start, _end)` keeps `x`'s old value under bald, not under GNU
/// ld). Passing GNU's own `ld --verbose` script with `-T` gives the
/// right value, so the built-in layout and the script disagree.
///
/// Offending code: `crates/bald-layout-assign-symbols/src/prep.rs`
/// `bss_start` (`if !lld && arch.is_riscv()` — the `.sbss` minimum should
/// also apply to LoongArch, ppc32 and SH-4, whose scripts share the
/// RISC-V ordering).
#[test]
fn a34_defscriptt_01_builtin_bss_start_precedes_sbss_on_loongarch_and_ppc32() {
    if !have("llvm-mc") {
        eprintln!("skipping: llvm-mc not found");
        return;
    }
    let case = Case::new();
    for (triple, qemu, source) in [
        ("loongarch64", "qemu-loongarch64-static", LOONGARCH_SBSS_IN_BSS_RANGE),
        ("powerpc", "qemu-ppc-static", PPC32_SBSS_IN_BSS_RANGE),
    ] {
        let obj = case.asm(triple, triple, source);
        let image = format!("{triple}.out");
        case.link(&["-static", "-o", &image, &obj]);
        if !have(qemu) {
            eprintln!("skipping the run on {triple}: {qemu} not found");
            continue;
        }
        assert_eq!(
            case.exit_status(Some(qemu), &image),
            0,
            "{triple}: .sbss must lie inside [__bss_start, _end) as with GNU ld 2.44 \
             (exit bit 0: below __bss_start, bit 1: past _end); layout:\n{}",
            case.sections(&image)
        );
    }
}

/// x86-64: exit status bit 0 if `small_data` (in `.sdata`) ends past
/// `_edata`, bit 1 if `small_bss` (in `.sbss`) lies below `__bss_start`.
const X86_64_SMALL_DATA_RANGES: &str = "\
\t.text
\t.globl\t_start
_start:
\txorl\t%edi, %edi
\tleaq\tsmall_data+4(%rip), %rax
\tleaq\t_edata(%rip), %rcx
\tcmpq\t%rcx, %rax
\tjbe\t1f
\torl\t$1, %edi
1:\tleaq\tsmall_bss(%rip), %rax
\tleaq\t__bss_start(%rip), %rcx
\tcmpq\t%rcx, %rax
\tjae\t2f
\torl\t$2, %edi
2:\tmovl\t$60, %eax
\tsyscall
\t.section .rodata.tab,\"a\"
\t.long 1
\t.data
\t.quad 1
\t.section .sdata,\"aw\"
\t.p2align 2
small_data:\t.long 5
\t.section .sbss,\"aw\",@nobits
\t.p2align 2
small_bss:\t.zero 4
\t.bss
\t.p2align 4
big_bss:\t.zero 32
";

/// LoongArch64: exit status 1 if `small_data` (in `.sdata`) ends past
/// `_edata`.
const LOONGARCH_SDATA_BEFORE_EDATA: &str = "\
\t.text
\t.globl\t_start
_start:
\tla.pcrel\t$t0, small_data
\taddi.d\t$t0, $t0, 4
\tla.pcrel\t$t1, _edata
\tsltu\t$a0, $t1, $t0
\tori\t$a7, $zero, 93
\tsyscall\t0
\t.section .rodata.tab,\"a\"
\t.word 1
\t.data
\t.dword 1
\t.section .sdata,\"aw\"
\t.p2align 2
small_data:\t.word 5
\t.bss
\t.p2align 3
big_bss:\t.zero 16
";

/// Severity: wrong-output (run time: initialised data past `_edata`,
/// zero-initialised data below `__bss_start`). Category A.
///
/// Reference rule: an `INSERT` fragment augments the default script; it
/// does not move `_edata` or `__bss_start` relative to sections it does
/// not name. With GNU ld 2.42 (`/usr/bin/ld`) and 2.44, `.sdata` ends at
/// or below `_edata` and `.sbss` starts at or above `__bss_start` with or
/// without `-T insert.ld` (x86-64: both are orphans placed after `.data`
/// and after `.bss`; LoongArch, ppc32, SH-4, s390x, SPARC64, ppc64le:
/// likewise, the scripts' own `.sdata`/`.sbss` statements or orphans).
/// bald without `-T` agrees. Any GNU-mode `INSERT` (here `SECTIONS { .tab
/// : { KEEP(*(.rodata.tab)) } } INSERT AFTER .rodata;`, nothing to do with
/// the data) switches `_edata`/`__bss_start` to the INSERT cursor
/// evaluator, whose cut-offs are `.data1` and `.bss` on every target but
/// RISC-V: `_edata` lands before `.sdata` and `__bss_start` after `.sbss`.
///
/// Repro: `ld -o a.out start.o` gives exit 0 with GNU ld 2.42/2.44 and
/// with bald; `ld -T insert.ld -o a.out start.o` gives 0 with GNU ld and
/// 3 with bald on x86-64, and 1 (`.sdata` past `_edata`) with bald on
/// LoongArch (`-static`, qemu-loongarch64; GNU ld 2.44: 0). The same
/// cut-off makes `INSERT BEFORE .bss` of a NOBITS section put
/// `__bss_start` after that section on LoongArch, where GNU ld 2.44 (whose
/// LoongArch script has `__bss_start = .; .sbss ... .bss`) puts it before. Seen first in the default-script matrix as LoongArch
/// glibc programs (crtbegin's `.sdata`) linked with an `INSERT AFTER
/// .data` fragment, where `_edata` falls 8 bytes short of GNU's; a glibc
/// C program with `.sdata`/`.sbss` objects that clears `[__bss_start,
/// _end)` keeps its `.sbss` value under bald with `-T insert.ld` only.
///
/// Offending code: `crates/bald-layout-insert-contract/src/bounds.rs`
/// `evaluate` (and `replay_assignments`): `file_rank`/`bss_rank` use
/// `.sdata`/`.sbss` only `if arch.is_riscv()`.
#[test]
fn a34_defscriptt_02_insert_moves_edata_before_sdata_and_bss_start_after_sbss() {
    if !have("llvm-mc") {
        eprintln!("skipping: llvm-mc not found");
        return;
    }
    let case = Case::new();
    let obj = case.asm("x86_64", "start", X86_64_SMALL_DATA_RANGES);
    std::fs::write(case.path("insert.ld"), "SECTIONS { .tab : { KEEP(*(.rodata.tab)) } } INSERT AFTER .rodata;\n")
        .unwrap();
    case.link(&["-o", "plain.out", &obj]);
    assert_eq!(case.exit_status(None, "plain.out"), 0, "control link:\n{}", case.sections("plain.out"));
    case.link(&["-T", "insert.ld", "-o", "insert.out", &obj]);
    assert_eq!(
        case.exit_status(None, "insert.out"),
        0,
        "with an unrelated INSERT, .sdata must end at or below _edata and .sbss start at or above \
         __bss_start, as with GNU ld 2.42/2.44 (exit bit 0: .sdata past _edata, bit 1: .sbss below \
         __bss_start); layout:\n{}",
        case.sections("insert.out")
    );
    if have("qemu-loongarch64-static") {
        let obj = case.asm("loongarch64", "la", LOONGARCH_SDATA_BEFORE_EDATA);
        case.link(&["-static", "-o", "la-plain.out", &obj]);
        case.link(&["-static", "-T", "insert.ld", "-o", "la-insert.out", &obj]);
        let qemu = Some("qemu-loongarch64-static");
        assert_eq!(case.exit_status(qemu, "la-plain.out"), 0, "control link:\n{}", case.sections("la-plain.out"));
        assert_eq!(
            case.exit_status(qemu, "la-insert.out"),
            0,
            "LoongArch with an unrelated INSERT: .sdata must end at or below _edata (GNU ld 2.44); \
             layout:\n{}",
            case.sections("la-insert.out")
        );
    }
}
