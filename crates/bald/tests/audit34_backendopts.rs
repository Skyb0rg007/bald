#![cfg(target_os = "linux")]
//! Audit 34 (round 15), BACKENDOPTS: GNU options and defaults whose effect
//! depends on the back end, compared per target with GNU ld 2.44 (Debian
//! cross binutils, checked against the binutils-2.44 `bfd/elf*-<arch>.c`
//! sources) by running the programs under qemu-user with glibc 2.39 cross
//! sysroots.
//!
//! The tests are freestanding (`_start`, raw exit system calls) and need
//! only `llvm-mc`, `readelf` and, for the run-time half, `qemu-<arch>-static`
//! plus a glibc sysroot for the dynamic loader: `/usr/<triplet>` or the
//! directory named by `BALD_A34_SYSROOT_<ARCH>` (e.g.
//! `BALD_A34_SYSROOT_ARM=/path/to/usr/arm-linux-gnueabihf`). Each test also
//! checks the loader-visible records that decide the run-time value, so it
//! fails without a sysroot; with one it also runs the program and checks the
//! exit status.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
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
        std::os::unix::fs::symlink(bald_executable(), dir.join("ld")).unwrap();
        Self { _tmp: tmp, dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn asm(&self, triple: &str, name: &str, source: &str) -> String {
        std::fs::write(self.path(&format!("{name}.s")), source).unwrap();
        let obj = format!("{name}.o");
        let out = Command::new("llvm-mc")
            .args(["-filetype=obj", "-triple", triple, &format!("{name}.s"), "-o", &obj])
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "llvm-mc {triple}: {}", String::from_utf8_lossy(&out.stderr));
        obj
    }

    /// bald as GNU ld.
    fn link(&self, args: &[&str]) {
        let out =
            Command::new(self.path("ld")).args(args).current_dir(&self.dir).env("BALD_CACHE", "0").output().unwrap();
        assert!(out.status.success(), "ld {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// `(type, symbol)` of every dynamic relocation in `image`.
    fn dynamic_relocations(&self, image: &str) -> Vec<(String, String)> {
        let out = Command::new("readelf").args(["-rW", image]).current_dir(&self.dir).output().unwrap();
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|line| {
                let mut fields = line.split_whitespace();
                let offset = fields.next()?;
                u64::from_str_radix(offset, 16).ok()?;
                let _info = fields.next()?;
                let rtype = fields.next()?;
                let _value = fields.next();
                let symbol = fields.next().unwrap_or_default();
                Some((rtype.to_owned(), symbol.to_owned()))
            })
            .collect()
    }

    /// Run `image` under `qemu` with `sysroot`'s loader, the case directory
    /// on `LD_LIBRARY_PATH` and `preload` preloaded; the exit status.
    fn run(&self, qemu: &str, sysroot: &Path, image: &str, preload: &str) -> i32 {
        Command::new(qemu)
            .arg("-L")
            .arg(sysroot)
            .arg(self.path(image))
            .env("LD_LIBRARY_PATH", &self.dir)
            .env("LD_PRELOAD", self.path(preload))
            .current_dir(&self.dir)
            .output()
            .unwrap()
            .status
            .code()
            .unwrap_or(-1)
    }
}

/// The glibc sysroot for `arch` (`BALD_A34_SYSROOT_<ARCH>`, else
/// `/usr/<triplet>`) when it holds `loader`.
fn sysroot(arch: &str, triplet: &str, loader: &str) -> Option<PathBuf> {
    let root = std::env::var_os(format!("BALD_A34_SYSROOT_{}", arch.to_ascii_uppercase()))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("/usr/{triplet}")));
    root.join(loader.trim_start_matches('/')).exists().then_some(root)
}

struct Target {
    arch: &'static str,
    triple: &'static str,
    triplet: &'static str,
    loader: &'static str,
    qemu: &'static str,
    /// Assembly prologue (ARM: hard-float build attributes).
    prologue: &'static str,
    /// Defines a global function `name`.
    function: &'static str,
    /// `_start`: holds a never-executed PLT call of the weak `wf` (and, on
    /// ppc32, an absolute `wf@ha`/`wf@l` code reference) and exits with 5
    /// when the data word `pf` (`.data`, initialised to `wf`) is non-zero,
    /// else 1.
    program: &'static str,
}

const NON_PIE_WEAK_TARGETS: [Target; 4] = [
    Target {
        arch: "arm",
        triple: "armv7a-linux-gnueabihf",
        triplet: "arm-linux-gnueabihf",
        loader: "/lib/ld-linux-armhf.so.3",
        qemu: "qemu-arm-static",
        prologue: "\t.eabi_attribute 28, 1\n",
        function: "\t.text\n\t.globl NAME\n\t.type NAME,%function\nNAME:\n\tbx lr\n",
        program: "\
\t.syntax unified
\t.arm
\t.weak wf
\t.globl _start
_start:
\tb 1f
\tbl wf
1:\tldr r1, .Lpf
\tldr r1, [r1]
\tmov r0, #1
\tcmp r1, #0
\tmovne r0, #5
\tmov r7, #1
\tsvc #0
.Lpf:\t.word pf
\t.data
\t.globl pf
pf:\t.word wf
",
    },
    Target {
        arch: "s390x",
        triple: "s390x-linux-gnu",
        triplet: "s390x-linux-gnu",
        loader: "/lib/ld64.so.1",
        qemu: "qemu-s390x-static",
        prologue: "",
        function: "\t.text\n\t.globl NAME\n\t.type NAME,@function\nNAME:\n\tbr %r14\n",
        program: "\
\t.weak wf
\t.globl _start
_start:
\tj 1f
\tbrasl %r14, wf@PLT
1:\tlarl %r1, pf
\tlg %r3, 0(%r1)
\tlghi %r2, 1
\tcgije %r3, 0, 2f
\tlghi %r2, 5
2:\tsvc 1
\t.data
\t.globl pf
pf:\t.quad wf
",
    },
    Target {
        arch: "sparc64",
        triple: "sparc64-linux-gnu",
        triplet: "sparc64-linux-gnu",
        loader: "/lib64/ld-linux.so.2",
        qemu: "qemu-sparc64-static",
        prologue: "",
        function: "\t.text\n\t.globl NAME\n\t.type NAME,@function\nNAME:\n\tretl\n\t nop\n",
        program: "\
\t.weak wf
\t.globl _start
_start:
\tba,a 1f
\tcall wf
\t nop
1:\tsethi %hi(pf), %g1
\tor %g1, %lo(pf), %g1
\tldx [%g1], %g2
\tmov 1, %o0
\tmovrnz %g2, 5, %o0
\tmov 1, %g1
\tta 0x6d
\t.data
\t.globl pf
\t.align 8
pf:\t.xword wf
",
    },
    Target {
        arch: "ppc",
        triple: "powerpc-linux-gnu",
        triplet: "powerpc-linux-gnu",
        loader: "/lib/ld.so.1",
        qemu: "qemu-ppc-static",
        prologue: "",
        function: "\t.text\n\t.globl NAME\n\t.type NAME,@function\nNAME:\n\tblr\n",
        program: "\
\t.weak wf
\t.globl _start
_start:
\tb 1f
\tbl wf@plt
1:\tlis 5, wf@ha
\taddi 5, 5, wf@l
\tlis 4, pf@ha
\tlwz 4, pf@l(4)
\tli 3, 1
\tcmpwi 4, 0
\tbeq 2f
\tli 3, 5
2:\tli 0, 1
\tsc
\t.data
\t.globl pf
pf:\t.long wf
",
    },
];

/// Severity: wrong-output (run time: a data word naming an undefined weak
/// function is bound by a later-loaded definition although the program's
/// code sees the function as absent). Category A.
///
/// Reference rule: in a position-dependent executable GNU ld 2.44 resolves
/// a data word naming an undefined weak symbol to 0 at link time on ARM,
/// s390x and SPARC64 even when the symbol is dynamic because it is also
/// called through the PLT: `allocate_dynrelocs` (`elf32-arm.c`,
/// `elf64-s390.c`, `elfxx-sparc.c`, non-PIC branch) drops the dynamic
/// relocations of a symbol with `non_got_ref` (any absolute data
/// reference). ppc32 (`elf32-ppc.c`) drops them when any of them is in a
/// read-only section (here the `lis/addi wf@ha/@l` code reference) unless
/// `-z dynamic-undefined-weak` is given. So every reference to `wf` agrees:
/// it is 0 and stays 0 when a library loaded later (`LD_PRELOAD`) defines
/// it. GNU's programs exit 1 with and without the preload (qemu-user,
/// glibc 2.39).
///
/// Repro: `_start` holds a (skipped) `bl wf` / `brasl wf@PLT` / `call wf`
/// / `bl wf@plt` and a `.data` word `pf: .word wf`; `ld a.o libo.so`
/// (no `-pie`), run with `LD_PRELOAD=libp.so` (defines `wf`). bald keeps
/// the PLT import and writes a symbolic `R_ARM_ABS32` / `R_390_64` /
/// `R_SPARC_64` / `R_PPC_ADDR32` record for `pf`, so the loader stores the
/// preloaded `wf` in `pf` while the code's own `wf` stays 0: exit 5. The
/// A34-ARCHDYN-09 / A34-FIXREGRESS-05 repair settles data-only weak words;
/// a weak symbol that also has a PLT call (or, on ppc32, any undefined weak
/// at all) still gets the symbolic word. x86, AArch64, RISC-V, LoongArch,
/// m68k and SH-4 agree with GNU.
///
/// Offender: `crates/bald-layout-dyn-inputs/src/weak.rs` `direct_zero`
/// (keeps the whole import when `plt_call()`/`got()` is set, instead of
/// settling only the data words) and its gate in
/// `crates/bald-layout-dyn-inputs/src/inputs.rs` `collect` (`Ppc32`
/// excluded).
#[test]
fn a34_backendopts_01_non_pie_called_weak_function_data_word_stays_zero() {
    if !have("llvm-mc") || !have("readelf") {
        eprintln!("skipping: llvm-mc or readelf not found");
        return;
    }
    let mut failures = Vec::new();
    let mut ran = Vec::new();
    for target in &NON_PIE_WEAK_TARGETS {
        let case = Case::new();
        let arch = target.arch;
        let o =
            case.asm(target.triple, "o", &format!("{}{}", target.prologue, target.function.replace("NAME", "other")));
        let p = case.asm(target.triple, "p", &format!("{}{}", target.prologue, target.function.replace("NAME", "wf")));
        let a = case.asm(target.triple, "a", &format!("{}{}", target.prologue, target.program));
        case.link(&["-shared", "-soname", "libo.so", &o, "-o", "libo.so"]);
        case.link(&["-shared", "-soname", "libp.so", &p, "-o", "libp.so"]);
        case.link(&[&a, "libo.so", "-dynamic-linker", target.loader, "-o", "a.out"]);
        let words: Vec<String> = case
            .dynamic_relocations("a.out")
            .into_iter()
            .filter(|(rtype, symbol)| symbol == "wf" && !rtype.ends_with("JUMP_SLOT") && !rtype.ends_with("JMP_SLOT"))
            .map(|(rtype, _)| rtype)
            .collect();
        if !words.is_empty() {
            failures.push(format!(
                "{arch}: data word `pf` of the undefined weak `wf` has dynamic record(s) {words:?}; GNU ld 2.44 writes none (0 at link time)"
            ));
        }
        if let Some(root) = sysroot(arch, target.triplet, target.loader)
            && have(target.qemu)
        {
            let status = case.run(target.qemu, &root, "a.out", "libp.so");
            ran.push(arch);
            if status != 1 {
                failures.push(format!(
                    "{arch}: with LD_PRELOAD defining wf the program exits {status}; GNU ld 2.44's exits 1 (pf stays 0)"
                ));
            }
        } else {
            eprintln!("{arch}: no sysroot or {}; run-time half not run", target.qemu);
        }
    }
    eprintln!("ran under qemu: {ran:?}");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Severity: wrong-output (run time: an undefined weak object that a
/// later-loaded library defines stays null under `-z
/// dynamic-undefined-weak`). Category A.
///
/// Reference rule: `-z dynamic-undefined-weak` exists in GNU ld's x86 and
/// PowerPC emulations. For ppc32 executables (`elf32-ppc.c`
/// `allocate_dynrelocs`, non-PIC branch: `info->dynamic_undefined_weak >
/// 0` keeps the dynamic relocations of an undefined weak even in
/// read-only sections) GNU ld 2.44 makes the absolute `lis 4, wd@ha; addi
/// 4, 4, wd@l` code reference dynamic text relocations (`R_PPC_ADDR16_HA`
/// / `R_PPC_ADDR16_LO wd`, `DT_TEXTREL`), so a definition loaded later
/// binds it: GNU's program exits 7 with `LD_PRELOAD` of a library that
/// defines `wd = 7` (qemu-ppc, glibc 2.39), and 1 without the option.
///
/// Repro: `ld -z dynamic-undefined-weak a.o libo.so` (no `-pie`) with the
/// program below. bald writes no record against `wd` (it settles the code
/// reference to 0), so the preloaded `wd` is never seen: exit 1. x86
/// (i386, x86-64) and ppc64 executables agree with GNU.
///
/// Offender: GNU-mode ppc32 undefined-weak import decision —
/// `crates/bald-layout-dyn-inputs/src/inputs.rs` `collect` (the
/// `dynamic_undefined_weak == Some(true)` import of directly referenced
/// weak symbols is x86-only) with the ppc32 scan of `R_PPC_ADDR16_*`
/// against an undefined weak (`crates/bald-reloc-scan-ppc32`).
#[test]
fn a34_backendopts_02_ppc32_dynamic_undefined_weak_binds_absolute_code_references() {
    if !have("llvm-mc") || !have("readelf") {
        eprintln!("skipping: llvm-mc or readelf not found");
        return;
    }
    let case = Case::new();
    let triple = "powerpc-linux-gnu";
    let o = case.asm(triple, "o", "\t.text\n\t.globl other\n\t.type other,@function\nother:\n\tblr\n");
    let p = case.asm(triple, "p", "\t.data\n\t.globl wd\n\t.type wd,@object\n\t.size wd, 4\nwd:\n\t.long 7\n");
    let a = case.asm(
        triple,
        "a",
        "\
\t.weak wd
\t.globl _start
_start:
\tlis 4, wd@ha
\taddi 4, 4, wd@l
\tli 3, 1
\tcmpwi 4, 0
\tbeq 2f
\tlwz 3, 0(4)
2:\tli 0, 1
\tsc
",
    );
    case.link(&["-shared", "-soname", "libo.so", &o, "-o", "libo.so"]);
    case.link(&["-shared", "-soname", "libp.so", &p, "-o", "libp.so"]);
    case.link(&["-z", "dynamic-undefined-weak", &a, "libo.so", "-dynamic-linker", "/lib/ld.so.1", "-o", "a.out"]);
    let mut failures = Vec::new();
    let records: Vec<String> = case
        .dynamic_relocations("a.out")
        .into_iter()
        .filter(|(_, symbol)| symbol == "wd")
        .map(|(rtype, _)| rtype)
        .collect();
    if records != ["R_PPC_ADDR16_HA", "R_PPC_ADDR16_LO"] {
        failures.push(format!(
            "records against wd: {records:?}; GNU ld 2.44 writes R_PPC_ADDR16_HA and R_PPC_ADDR16_LO (DT_TEXTREL)"
        ));
    }
    if let Some(root) = sysroot("ppc", "powerpc-linux-gnu", "/lib/ld.so.1")
        && have("qemu-ppc-static")
    {
        let status = case.run("qemu-ppc-static", &root, "a.out", "libp.so");
        if status != 7 {
            failures.push(format!("with LD_PRELOAD defining wd = 7 the program exits {status}; GNU ld 2.44's exits 7"));
        }
    } else {
        eprintln!("no ppc sysroot or qemu-ppc-static; run-time half not run");
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// GCC 13 `sh4-linux-gnu-gcc -O1 -mrelax -ffreestanding -fno-inline
/// -fno-asynchronous-unwind-tables -c` (GNU as 2.44) of
/// `int f(int); void _start(void) { exit-syscall(f(1)); } int f(int x) {
/// return x + 4; }`: `_start` calls `f` through `mov.l .L6,r0; .uses .L5;
/// jsr @r0` and exits with its result (5). The relaxation markers
/// `R_SH_CODE`, `R_SH_DATA`, `R_SH_LABEL`, `R_SH_ALIGN`, `R_SH_USES` and
/// `R_SH_COUNT`, and the PC-relative `R_SH_DIR8WPL` / `R_SH_IND12W` that
/// `as --relax` leaves for the linker, are in `.rela.text`.
const SH4_MRELAX_OBJECT: [&str; 20] = [
    "7f454c4601010100000000000000000001002a0001000000000000000000000020020000090000003400000000002800",
    "0a00090043600b0004700900224f04d00b4001e4036401e311c3feaf0900090000000000004743433a20285562756e74",
    "752031332e332e302d367562756e7475327e32342e3034292031332e332e300000000000000000000000000000000000",
    "0100000000000000000000000400f1ff0000000000000000000000000300010000000000000000000000000003000300",
    "000000000000000000000000030004000000000000000000000000000300060000000000000000000000000003000500",
    "050000000000000006000000120001000700000008000000180000001200010000742e630066005f7374617274000000",
    "000000001e00000000000000060000001f00000000000000080000001e000000000000000a0000002000000000000000",
    "0a00000005020000000000000c0000001b020000faffffff1600000020000000000000001a0000002000000000000000",
    "1a0000001f000000000000001c0000000107000000000000060000001d00000002000000160000000402000012000000",
    "1a0000001d00000002000000200000001d000000020000001c0000001c00000001000000002e73796d746162002e7374",
    "72746162002e7368737472746162002e72656c612e74657874002e64617461002e627373002e636f6d6d656e74002e6e",
    "6f74652e474e552d737461636b0000000000000000000000000000000000000000000000000000000000000000000000",
    "000000000000000020000000010000000600000000000000340000002000000000000000000000000400000000000000",
    "1b00000004000000400000000000000020010000b40000000700000001000000040000000c0000002600000001000000",
    "03000000000000005400000000000000000000000000000001000000000000002c000000080000000300000000000000",
    "54000000000000000000000000000000010000000000000031000000010000003000000000000000540000002c000000",
    "000000000000000001000000010000003a00000001000000000000000000000080000000000000000000000000000000",
    "010000000000000001000000020000000000000000000000800000009000000008000000070000000400000010000000",
    "09000000030000000000000000000000100100000e000000000000000000000001000000000000001100000003000000",
    "0000000000000000d40100004a00000000000000000000000100000000000000",
];

/// Severity: rejection (valid link refused). Category D.
///
/// Reference rule: GNU ld 2.44 for SH (`elf32-sh.c`) links objects
/// assembled for relaxation (`gcc -mrelax`, `as --relax`): without
/// `--relax` it ignores the marker relocations `R_SH_CODE`, `R_SH_DATA`,
/// `R_SH_LABEL`, `R_SH_ALIGN`, `R_SH_USES`, `R_SH_COUNT` and resolves the
/// PC-relative `R_SH_DIR8WPL` (`mov.l @(disp,pc)`) and `R_SH_IND12W`
/// (`bra`/`bsr`) the assembler left in place; with `--relax` it also
/// shortens `jsr` sequences. Both `sh4-linux-gnu-ld a.o` and
/// `sh4-linux-gnu-ld --relax a.o` give a program that exits 5 under
/// qemu-sh4.
///
/// Repro: the object above, `ld a.o -o a.out`. bald refuses it: "a.o:
/// R_SH_CODE is not supported on sh4" (the same for any `-mrelax` C
/// object, executable or `-shared`, with or without `--relax`).
///
/// Offender: `crates/bald-reloc-scan-sh4/src/lib.rs` `scan` (falls through
/// to "is not supported on sh4" for the marker and short PC-relative
/// types) and `crates/bald-output-apply-sh4` (no `R_SH_DIR8WPL` /
/// `R_SH_IND12W` application).
#[test]
fn a34_backendopts_03_sh4_mrelax_objects_link_and_run() {
    let case = Case::new();
    let hex: String = SH4_MRELAX_OBJECT.concat();
    let bytes: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
    std::fs::write(case.path("a.o"), bytes).unwrap();
    let mut failures = Vec::new();
    case.link(&["-r", "a.o", "-o", "partial.o"]);
    for (flags, object) in [(&[][..], "a.o"), (&["--relax"][..], "a.o"), (&[][..], "partial.o")] {
        let mut args = flags.to_vec();
        args.extend([object, "-o", "a.out"]);
        let out =
            Command::new(case.path("ld")).args(&args).current_dir(&case.dir).env("BALD_CACHE", "0").output().unwrap();
        if !out.status.success() {
            failures.push(format!("ld {args:?} refused: {}", String::from_utf8_lossy(&out.stderr).trim()));
            continue;
        }
        if have("qemu-sh4-static") {
            let status = Command::new("qemu-sh4-static").arg(case.path("a.out")).output().unwrap().status.code();
            if status != Some(5) {
                failures.push(format!("ld {args:?}: program exits {status:?}; GNU ld 2.44's exits 5"));
            }
        } else {
            eprintln!("no qemu-sh4-static; run-time half not run");
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
