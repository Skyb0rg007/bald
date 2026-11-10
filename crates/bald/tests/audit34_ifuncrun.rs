#![cfg(target_os = "linux")]
//! Audit 34, IFUNCRUN (round 13, strict criteria): a systematic IFUNC
//! run-time matrix. IFUNC kinds (static, global, hidden, protected, weak,
//! exported from a library, defined in the executable and referenced from a
//! library, `__attribute__((alias))`, `--defsym` and script aliases) x
//! reference forms (direct, PLT and `-fno-plt` calls, GOT loads, `.data` and
//! `.data.rel.ro` words, PC/TOC-relative addresses, address comparisons
//! across three modules, calls through pointers stored by another module,
//! resolvers that call another IFUNC or read relocated data) x options
//! (`-Bsymbolic[-functions]`, `--dynamic-list[-data]`, `--export-dynamic`,
//! version-script locals, `-z now`, `-z pack-relative-relocs`,
//! `--gc-sections`, `--icf=all`) x output kinds (non-PIE, PIE, static,
//! static PIE, shared) on x86-64, i386, AArch64, ARM/Thumb, RISC-V 64,
//! ppc64le, ppc64 ELFv1, ppc32, s390x, LoongArch64 and sparc64, compiled by
//! clang 18 against glibc 2.39 cross sysroots, linked by GNU ld 2.44,
//! LLD 23.1.1 and both bald personalities and run under qemu-user. Each test
//! here is a minimized divergence that runs under qemu-user without a
//! sysroot.

use bald_test_support_base::bald_executable;
use std::path::PathBuf;
use std::process::{Command, Output};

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
        for name in ["ld", "ld.lld"] {
            std::os::unix::fs::symlink(bald_executable(), dir.join(name)).unwrap();
        }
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

    /// bald run as `flavor` (`ld` or `ld.lld`).
    fn run(&self, flavor: &str, args: &[&str]) -> Output {
        Command::new(self.path(flavor)).args(args).current_dir(&self.dir).env("BALD_CACHE", "0").output().unwrap()
    }

    fn link(&self, flavor: &str, args: &[&str]) {
        let out = self.run(flavor, args);
        assert!(out.status.success(), "{flavor} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// Exit status of `image` run under `qemu` (-1 for a signal).
    fn exit_status(&self, qemu: &str, image: &str) -> i32 {
        let out = Command::new(qemu).arg(self.path(image)).current_dir(&self.dir).output().unwrap();
        out.status.code().unwrap_or(-1)
    }
}

/// A freestanding ppc64 ELFv1 static program: `_start` applies its own
/// `.rela.iplt` records (`R_PPC64_JMP_IREL`: copy the resolver's
/// descriptor; `R_PPC64_IRELATIVE`: store its result), as glibc's static
/// start-up does, then takes `&f` TOC-relatively (clang's code for `&f`
/// of a function defined in the module: `addis/addi f@toc`) when `TAKE`
/// is defined, and calls `bl f`, exiting with its result (42).
const PPC64_V1_IFUNC_CALL: &str = "\
.abiversion 1
.section .opd,\"aw\",@progbits
.p2align 3
.globl _start
.type _start,@function
_start: .quad .Lstart, .TOC.@tocbase, 0
res: .quad .Lres, .TOC.@tocbase, 0
impl: .quad .Limpl, .TOC.@tocbase, 0
.globl f
.type f,@gnu_indirect_function
.set f, res
.section .toc,\"aw\",@progbits
.Lrs: .quad __rela_iplt_start
.Lre: .quad __rela_iplt_end
.text
.Lres: addis 3,2,impl@toc@ha
 addi 3,3,impl@toc@l
 blr
.Limpl: li 3,42
 blr
.Lstart:
 ld 30,.Lrs@toc(2)
 ld 29,.Lre@toc(2)
1: cmpld 30,29
 bge 2f
 ld 28,0(30)
 ld 27,16(30)
 lwz 26,12(30)
 ld 12,0(27)
 mtctr 12
 bctrl
 cmpwi 26,0xf7
 bne 3f
 ld 5,0(3)
 std 5,0(28)
 ld 5,8(3)
 std 5,8(28)
 ld 5,16(3)
 std 5,16(28)
 b 4f
3: std 3,0(28)
4: addi 30,30,24
 b 1b
2:
.ifdef TAKE
 addis 31,2,f@toc@ha
 addi 31,31,f@toc@l
.endif
 bl f
 nop
 li 0,1
 sc
";

/// Severity: wrong-output (run time: SIGSEGV at the first call of the IFUNC).
///
/// Reference rule: a call to an IFUNC enters its PLT/`.iplt` call stub,
/// whatever else refers to the symbol. GNU ld 2.44 does so for ppc64 ELFv1
/// PIEs and libraries (clang-compiled `int f(void) __attribute__((ifunc))`
/// with `return f();` and `&f`, run under qemu-ppc64 with glibc 2.39: the
/// call prints 42; for executables, `-shared` with a hidden or protected
/// IFUNC, all the same); it refuses the static/non-PIE TOC-relative form
/// (`R_PPC64_TOC16_HA for indirect function unsupported`). bald accepts it.
///
/// Repro: ELFv1 object defining IFUNC `f`, taking `&f` with
/// `addis/addi f@toc` (`R_PPC64_TOC16_HA/LO`) and calling `bl f`. Once
/// `&f` is taken TOC-relatively, bald (both personalities; PIE, non-PIE,
/// static and `-shared` with hidden/protected `f`) resolves the `bl f`
/// (`R_PPC64_REL24`) to the IFUNC's canonical `.iplt` descriptor -- data --
/// instead of its `.text.iplt` call stub, so the call branches into the
/// descriptor and faults. Without the address reference the same call
/// enters the stub and the program exits 42.
///
/// Offender: `crates/bald-ppc64-calls/src/lib.rs` `Calls::plan` (and
/// `local_branch`): canonicalization clears `GF_IFUNC`, and
/// `address_stub`, which recognizes such a canonical IFUNC by its value,
/// handles only ELFv2 (`self.v1.is_none()`), not ELFv1's `.iplt`
/// descriptor slots. Likely a regression from the A34-PPC64-04 repair.
#[test]
fn a34_ifuncrun_01_ppc64_elfv1_call_of_address_taken_ifunc_enters_its_stub() {
    if !have("llvm-mc") || !have("qemu-ppc64-static") {
        eprintln!("skipping: llvm-mc/qemu-ppc64-static not found");
        return;
    }
    let case = Case::new();
    let plain = case.asm("powerpc64-linux-gnu", "plain", PPC64_V1_IFUNC_CALL);
    let taken = case.asm("powerpc64-linux-gnu", "taken", &format!(".set TAKE, 1\n{PPC64_V1_IFUNC_CALL}"));
    let mut failures = Vec::new();
    for flavor in ["ld", "ld.lld"] {
        let control = format!("plain-{flavor}");
        case.link(flavor, &["-static", "-o", &control, &plain]);
        assert_eq!(case.exit_status("qemu-ppc64-static", &control), 42, "{flavor}: control without `&f`");
        let image = format!("taken-{flavor}");
        case.link(flavor, &["-static", "-o", &image, &taken]);
        let status = case.exit_status("qemu-ppc64-static", &image);
        if status != 42 {
            failures.push(format!("{flavor}: `bl f` after `addis/addi f@toc` exits {status} (-1: signal), want 42"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Freestanding i386 library: IFUNC `g` (returns 42) and a data word naming
/// `ds`, a `--defsym ds=g` alias.
const I386_LIB: &str = r#"
static int g_impl(void) { return 42; }
static void *g_res(void) { return (void *)g_impl; }
int g(void) __attribute__((ifunc("g_res")));
extern int ds(void);
int (*dsp)(void) = ds;
"#;

/// Freestanding non-PIE i386 executable: exits with `g()`.
const I386_MAIN: &str = r#"
int g(void);
void _start(void) { int r = g(); __asm__ volatile("int $0x80" :: "a"(1), "b"(r)); __builtin_unreachable(); }
"#;

/// Severity: wrong-output (run time: SIGSEGV calling the library's IFUNC).
///
/// Reference rule (LLD 23.1.1): in `-shared` output a non-preemptible
/// IFUNC's absolute references get `R_386_IRELATIVE` records; the exported
/// IFUNC stays `STT_GNU_IFUNC` at its resolver in `.dynsym`, so the
/// executable's `JUMP_SLOT` is bound through the resolver. LLD 23's
/// library: `g` is `IFUNC` in `.dynsym` and the program exits 42 (with
/// `-Bsymbolic` and with `--dynamic-list={ g; }`). GNU ld 2.44 and bald's
/// GNU mode likewise.
///
/// Repro: i386 `-fPIC` library defining IFUNC `g` and a data word naming
/// `ds`, linked `ld.lld -shared --defsym ds=g -Bsymbolic` (or
/// `--dynamic-list` listing `g`); a non-PIE executable calls `g`. bald's
/// ld.lld mode makes the alias canonical and propagates that to `g`: `g`
/// is exported as `FUNC` at its `.iplt` entry. The i386 `.iplt` entry of a
/// library is PIC (`jmp *slot@GOT(%ebx)`), so the executable's PLT jumps
/// into it with the executable's `%ebx` and the program segfaults
/// (natively, glibc's /lib/ld-linux.so.2). Without the alias (or without
/// `-Bsymbolic`/`--dynamic-list`) bald's library exports `IFUNC` and the
/// program exits 42.
///
/// Offender: crates/bald-layout-ifunc-aliases/src/lib.rs `canonicalize`
/// (a canonical script alias spreads the canonical `.iplt` address to every
/// global sharing its definition) with the LLD-mode canonical-IFUNC choice
/// for the alias in `-shared` output.
#[test]
fn a34_ifuncrun_02_i386_lld_shared_defsym_alias_keeps_exported_ifunc_callable() {
    if !have("clang") || !std::path::Path::new("/lib/ld-linux.so.2").exists() {
        eprintln!("skipping: clang or the i386 glibc loader not found");
        return;
    }
    let case = Case::new();
    for (name, src, pic) in [("l", I386_LIB, "-fPIC"), ("m", I386_MAIN, "-fno-pie")] {
        std::fs::write(case.path(&format!("{name}.c")), src).unwrap();
        let out = Command::new("clang")
            .args(["--target=i686-linux-gnu", "-O1", pic, "-ffreestanding", "-fno-stack-protector", "-c"])
            .arg(format!("{name}.c"))
            .current_dir(&case.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "clang: {}", String::from_utf8_lossy(&out.stderr));
    }
    std::fs::write(case.path("dl"), "{ g; };\n").unwrap();
    let rpath = case.dir.to_str().unwrap().to_string();
    let mut failures = Vec::new();
    for (tag, opts) in [("plain", &[][..]), ("bsymbolic", &["-Bsymbolic"][..]), ("dynlist", &["--dynamic-list=dl"][..])]
    {
        let lib = format!("lib{tag}.so");
        let mut args = vec!["-shared", "-soname", &lib, "-o", &lib, "l.o", "--defsym", "ds=g"];
        args.extend_from_slice(opts);
        case.link("ld.lld", &args);
        let exe = format!("main-{tag}");
        case.link("ld.lld", &["--dynamic-linker=/lib/ld-linux.so.2", "-o", &exe, "m.o", &lib, "-rpath", &rpath]);
        let status = Command::new(case.path(&exe)).output().unwrap().status.code().unwrap_or(-1);
        if status != 42 {
            failures.push(format!("{tag}: exits {status} (-1: signal), want 42"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
