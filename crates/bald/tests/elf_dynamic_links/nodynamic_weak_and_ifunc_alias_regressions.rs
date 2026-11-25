#![cfg(target_os = "linux")]
//! Audit 34 (round 14), FIXREGRESS11: run-time regressions and incomplete
//! repairs in the source commits landed after FIXREGRESS10's base
//! (`5a14812f26`), up to `02a73ac90b`. Each test links a minimized program
//! with bald and runs it (natively, or under qemu-user with the RISC-V
//! cross sysroot), checking the observed value against GNU ld 2.44 / 2.42.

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

    /// Assemble `source` for `triple` (with `attrs`) with LLVM MC into `name`.o.
    fn asm(&self, triple: &str, attrs: &[&str], name: &str, source: &str) -> String {
        std::fs::write(self.path(&format!("{name}.s")), source).unwrap();
        let obj = format!("{name}.o");
        let out = Command::new("llvm-mc")
            .args(["-filetype=obj", "-triple", triple])
            .args(attrs)
            .args([&format!("{name}.s"), "-o", &obj])
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
        obj
    }

    /// bald as GNU ld.
    fn link(&self, args: &[&str]) {
        let out =
            Command::new(self.path("ld")).args(args).current_dir(&self.dir).env("BALD_CACHE", "0").output().unwrap();
        assert!(out.status.success(), "ld {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn status(command: &mut Command) -> i32 {
        command.output().unwrap().status.code().unwrap_or(-1)
    }
}

/// Section headers and symbol table of `image` (`llvm-readelf -SW`, `-sW`).
fn symbols(image: &Path) -> String {
    ["-SW", "-sW"]
        .iter()
        .map(|flag| {
            let out = Command::new("llvm-readelf").arg(flag).arg(image).output().unwrap();
            String::from_utf8_lossy(&out.stdout).into_owned()
        })
        .collect()
}

/// RISC-V 64: `_start` loads the weak `wk` through the GOT (and `other`, so
/// the library is needed) and exits with `wk()` (5), or 1 when `wk` is null.
const RISCV_WEAK_CALL: &str = "\
.weak wk
.globl _start
.type _start,@function
_start:
1: auipc a1, %got_pcrel_hi(other)
 ld a1, %pcrel_lo(1b)(a1)
 li a0, 1
2: auipc a2, %got_pcrel_hi(wk)
 ld a2, %pcrel_lo(2b)(a2)
 beqz a2, 3f
 jalr a2
3: li a7, 93
 ecall
";

/// Severity: wrong-output (run time: a weak reference that a later-loaded
/// library defines stays null). Category A. Incomplete A34-LOADERSEM-02
/// repair.
///
/// Reference rule: `-z dynamic-undefined-weak` / `-z
/// nodynamic-undefined-weak` exist only in GNU ld's x86 and PowerPC
/// emulations. GNU ld 2.44 for RISC-V (and 2.42, `/usr/bin/riscv64-linux-
/// gnu-ld`), ARM, s390x, LoongArch64, m68k and SPARC64 print "warning: -z
/// nodynamic-undefined-weak ignored" and keep the undefined weak `wk`
/// dynamic, so a library defining it at run time (here `LD_PRELOAD`) binds
/// it: GNU's program exits 5 under qemu-riscv64 + glibc 2.39, PIE and
/// non-PIE alike.
///
/// Repro: `ld [-pie] -z nodynamic-undefined-weak a.o libo.so` with the
/// program above, run with `LD_PRELOAD=libp.so` (`wk` returns 5). bald
/// settles `wk` to 0 (no `.dynsym` entry, GOT slot 0): exit 1. The
/// A34-LOADERSEM-02 repair made the switch a no-op for AArch64 only; on
/// every other non-x86, non-PowerPC target bald still applies it (seen in
/// `.dynsym` for ARM, s390x, LoongArch64, m68k `-pie`/`-shared` and
/// SPARC64 `-shared`, each of which GNU ld 2.44 keeps dynamic).
///
/// Offender: `crates/bald-elf-common-policy/src/lib.rs`
/// `dynamic_undefined_weak` and `crates/bald-elf-common-policy/src/targets.rs`
/// `symbol_policy` (`arch.is_aarch64()` instead of "not x86 or PowerPC").
#[test]
fn a34_fixregress11_01_riscv_ignores_nodynamic_undefined_weak() {
    let sysroot = std::env::var_os("BALD_TEST_RISCV64_SYSROOT")
        .or_else(|| std::env::var_os("BALD_A34_RISCV_SYSROOT"))
        .map_or_else(|| PathBuf::from("/usr/riscv64-linux-gnu"), PathBuf::from);
    if !have("llvm-mc") || !have("qemu-riscv64-static") || !sysroot.join("lib/libc.so.6").exists() {
        eprintln!("skipping: llvm-mc, qemu-riscv64-static or the RISC-V sysroot not found");
        return;
    }
    let case = Case::new();
    let attrs = ["-mattr=+d"];
    let o = case.asm("riscv64", &attrs, "o", ".globl other\n.type other,@function\nother: ret\n");
    let p = case.asm("riscv64", &attrs, "p", ".globl wk\n.type wk,@function\nwk: li a0, 5\n ret\n");
    let a = case.asm("riscv64", &attrs, "a", RISCV_WEAK_CALL);
    case.link(&["-shared", "-soname", "libo.so", &o, "-o", "libo.so"]);
    case.link(&["-shared", "-soname", "libp.so", &p, "-o", "libp.so"]);
    let mut failures = Vec::new();
    for mode in ["-pie", "-no-pie"] {
        let image = format!("a{mode}.out");
        case.link(&[
            mode,
            "-z",
            "nodynamic-undefined-weak",
            &a,
            "libo.so",
            "-dynamic-linker",
            "/lib/ld-linux-riscv64-lp64d.so.1",
            "-o",
            &image,
        ]);
        let status = Case::status(
            Command::new("qemu-riscv64-static")
                .arg("-L")
                .arg(&sysroot)
                .args(["-E", &format!("LD_LIBRARY_PATH={}", case.dir.display())])
                .args(["-E", "LD_PRELOAD=libp.so"])
                .arg(case.path(&image)),
        );
        if status != 5 {
            failures.push(format!("{mode}: preloaded wk not bound, exit {status} (GNU ld 2.44: 5)"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// x86-64 freestanding: stores 0x1234 into `keep` (a NOBITS section the
/// script inserts before `.bss`) and 7 into `zero` (`.bss`), clears
/// `[__bss_start, _end)` as a start-up or reset routine does, then exits
/// with bit 0 set if `keep` was cleared and bit 1 if `zero` was not.
const X86_64_CLEAR_BSS: &str = "\
\t.text
\t.globl\t_start
_start:
\tmovl\t$0x1234, keep(%rip)
\tmovl\t$7, zero(%rip)
\tleaq\t__bss_start(%rip), %rdi
\tleaq\t_end(%rip), %rcx
\tsubq\t%rdi, %rcx
\txorl\t%eax, %eax
\trep stosb
\txorl\t%edi, %edi
\tcmpl\t$0x1234, keep(%rip)
\tje\t1f
\torl\t$1, %edi
1:\tcmpl\t$0, zero(%rip)
\tje\t2f
\torl\t$2, %edi
2:\tmovl\t$60, %eax
\tsyscall
\t.section .keep,\"aw\",@nobits
\t.p2align 2
keep:\t.zero 4
\t.bss
\t.p2align 2
zero:\t.zero 4
";

/// Severity: wrong-output (run time: state outside the zero-initialised
/// range is cleared). Category A. Regression from `70aa8873a0` (the
/// A34-DEFSCRIPTT-02 repair).
///
/// Reference rule: GNU ld's x86-64 default script reads `_edata = .;
/// PROVIDE (edata = .); . = .; __bss_start = .; .bss : { ... }`, and an
/// `INSERT BEFORE .bss` fragment lands ahead of `__bss_start`: with
/// `SECTIONS { .keep (NOLOAD) : { *(.keep) } } INSERT BEFORE .bss;` GNU ld
/// 2.44 and 2.42 set `__bss_start` to the end of `.keep` (0x402004 for
/// `.keep` at 0x402000), so a routine clearing `[__bss_start, _end)` leaves
/// `.keep` alone and the program above exits 0 (`-no-pie`, `-static`,
/// `-static -pie`). The same holds for AArch64, ARM, i386, m68k, SPARC64
/// and ppc64le, whose GNU scripts share that tail (only RISC-V, LoongArch,
/// ppc32 and SH-4 put `__bss_start` ahead of `.sbss` and so of the
/// inserted section).
///
/// Repro: `ld -T keep.ld start.o` (bald, GNU personality): `__bss_start` is
/// 0x402000, at or below `.keep` (0x402050), so the clear wipes `keep` and
/// the program exits 1.
///
/// Offender: `crates/bald-layout-insert-contract/src/bounds.rs`
/// `evaluate` / `replay_assignments`: the repair took the `__bss_start`
/// cut-off from `.sbss`'s default rank on every target (formerly `.bss`
/// except on RISC-V), and an output inserted before `.bss` ranks after
/// `.sbss`, so it now falls after `__bss_start` on targets whose script
/// assigns `__bss_start` directly before `.bss`.
#[test]
fn a34_fixregress11_02_insert_before_bss_stays_below_bss_start() {
    if !have("llvm-mc") {
        eprintln!("skipping: llvm-mc not found");
        return;
    }
    let case = Case::new();
    std::fs::write(case.path("keep.ld"), "SECTIONS { .keep (NOLOAD) : { *(.keep) } } INSERT BEFORE .bss;\n").unwrap();
    let combined = X86_64_CLEAR_BSS
        .replace("\tmovl\t$7, zero(%rip)\n", "\tmovl\t$7, zero(%rip)\n\tmovl\t$9, small_bss(%rip)\n")
        .replace(
            "2:\tmovl\t$60, %eax\n",
            "2:\tcmpl\t$0, small_bss(%rip)\n\tje\t3f\n\torl\t$4, %edi\n3:\tmovl\t$60, %eax\n",
        )
        + ".section .sbss,\"aw\",@nobits\n.p2align 2\nsmall_bss: .zero 4\n";
    let mut failures = Vec::new();
    for (variant, source) in [("original", X86_64_CLEAR_BSS), ("with-sbss", combined.as_str())] {
        let obj = case.asm("x86_64", &[], &format!("start-{variant}"), source);
        for mode in [&["-no-pie"][..], &["-static"], &["-static", "-pie", "--no-dynamic-linker"]] {
            let image = format!("keep-{variant}-{}.out", mode.len());
            let mut args = mode.to_vec();
            args.extend(["-T", "keep.ld", "-o", &image, &obj]);
            case.link(&args);
            let status = Case::status(&mut Command::new(case.path(&image)));
            if status != 0 {
                failures.push(format!(
                    "{variant} {mode:?}: exit {status} (bit 0: `.keep` cleared; bit 1: `.bss` not cleared; bit 2: `.sbss` not cleared; GNU ld 2.44 exits 0)\n{}",
                    symbols(&case.path(&image))
                        .lines()
                        .filter(|l| l.contains("keep") || l.contains("bss") || l.contains(" _end"))
                        .collect::<Vec<_>>()
                        .join("\n")
                ));
            }
        }
    }
    // GNU places an AFTER fragment behind an empty .bss statement's orphans.
    // _end must cover both the orphan .sbss and the following inserted .keep.
    let absent = combined
        .replace("\tmovl\t$7, zero(%rip)\n", "")
        .replace("1:\tcmpl\t$0, zero(%rip)\n\tje\t2f\n\torl\t$2, %edi\n", "1:\n")
        .replace("\t.bss\n\t.p2align 2\nzero:\t.zero 4\n", "")
        + ".data\n.quad 1\n.section .sdata,\"aw\"\n.p2align 2\n.long 5\n";
    let obj = case.asm("x86_64", &[], "start-empty-bss", &absent);
    std::fs::write(case.path("after.ld"), "SECTIONS { .keep (NOLOAD) : { *(.keep) } } INSERT AFTER .bss;\n").unwrap();
    for mode in [&["-no-pie"][..], &["-static"], &["-static", "-pie", "--no-dynamic-linker"]] {
        let image = format!("after-empty-bss-{}.out", mode.len());
        let mut args = mode.to_vec();
        args.extend(["-T", "after.ld", "-o", &image, &obj]);
        case.link(&args);
        let status = Case::status(&mut Command::new(case.path(&image)));
        if status != 1 {
            failures.push(format!("AFTER empty .bss {mode:?}: exit {status}, want 1 (both .keep and .sbss cleared)"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// A C program with a global IFUNC `g_ifunc` and an alias `ds` the link
/// defines: exits with bit 0 set if the data words `&g_ifunc` and `&ds`
/// differ, bit 1 if the code-computed addresses differ, bit 2 if a call
/// through `ds` does not return 42.
const IFUNC_ALIAS_PROGRAM: &str = r#"
static int impl(void) { return 42; }
static void *res(void) { return impl; }
int g_ifunc(void) __attribute__((ifunc("res")));
extern int ds(void);
int (*volatile p1)(void) = g_ifunc;
int (*volatile p2)(void) = ds;
int main(void) {
  int (*volatile q)(void) = ds;
  int (*volatile r)(void) = g_ifunc;
  return (p1 != p2) | (q != r) << 1 | (q() != 42) << 2;
}
"#;

/// Severity: wrong-output (run time: one function, two addresses).
/// Category A. Incomplete A34-SYMRUN2-03 repair (IFUNCRUN noted this
/// symptom as that finding's root and did not file it separately).
///
/// Reference rule: LLD 23 gives a linker-defined alias of an IFUNC
/// (`--defsym ds=g_ifunc`, or `ds = g_ifunc;` in a script) the target's
/// canonical address, whatever other assignments the link has: with
/// clang-compiled objects, `-pie`, `-no-pie`, `-static` and `-static-pie`
/// programs above exit 0 under LLD 23.1.1 (x86-64, and likewise AArch64,
/// RISC-V, ARM, ppc32, ppc64le, s390x and LoongArch64 under qemu).
///
/// Repro: `gcc [-pie|-no-pie] prog.c -fuse-ld=lld` with bald as ld.lld and
/// `-Wl,--defsym=ds=g_ifunc -Wl,--defsym=n2=7`, or with a script holding
/// `ds = g_ifunc;`: exit 3 (both the data words and the code addresses of
/// `ds` and `g_ifunc` differ; the calls still reach the implementation). A
/// lone `--defsym ds=g_ifunc` exits 0. The A34-SYMRUN2-03 repair records
/// such bare aliases in ld.lld mode (`script_symbols_observed`), but the
/// ld.lld-mode IFUNC alias unification still gives the alias its own
/// `.iplt` entry once any other script or `--defsym` assignment is present.
///
/// Offender: `crates/bald-layout-ifunc-aliases/src/lib.rs` `canonicalize`
/// (the script-symbol alias walk) together with
/// `crates/bald-script-symbol-types/src/lib.rs` `script_symbols_observed`
/// (ld.lld-mode type/alias data of a bare alias beside other assignments).
#[test]
fn a34_fixregress11_03_lld_ifunc_alias_beside_other_assignments_shares_its_address() {
    if !have("gcc") {
        eprintln!("skipping: gcc not found");
        return;
    }
    let case = Case::new();
    std::os::unix::fs::symlink(bald_executable(), case.path("ld.lld")).unwrap();
    std::fs::write(case.path("prog.c"), IFUNC_ALIAS_PROGRAM).unwrap();
    std::fs::write(case.path("alias.t"), "ds = g_ifunc;\n").unwrap();
    let mut failures = Vec::new();
    for (mode, pic) in [("-pie", "-fPIE"), ("-no-pie", "-fno-pie")] {
        let obj = format!("prog{mode}.o");
        let out =
            Command::new("gcc").args(["-O1", pic, "-c", "prog.c", "-o", &obj]).current_dir(&case.dir).output().unwrap();
        assert!(out.status.success(), "gcc: {}", String::from_utf8_lossy(&out.stderr));
        for (label, extra) in
            [("defsyms", &["-Wl,--defsym=ds=g_ifunc", "-Wl,--defsym=n2=7"][..]), ("script", &["alias.t"][..])]
        {
            let image = format!("prog{mode}-{label}");
            let out = Command::new("gcc")
                .current_dir(&case.dir)
                .env("BALD_CACHE", "0")
                .arg(format!("-B{}/", case.dir.display()))
                .args(["-fuse-ld=lld", mode, &obj])
                .args(extra)
                .args(["-o", &image])
                .output()
                .unwrap();
            assert!(out.status.success(), "{mode} {label}: {}", String::from_utf8_lossy(&out.stderr));
            let status = Case::status(&mut Command::new(case.path(&image)));
            if status != 0 {
                failures.push(format!(
                    "{mode} {label}: exit {status} (bit 0: data words differ, bit 1: code addresses differ; LLD 23: 0)"
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
