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
.ifndef DYNAMIC
.Lrs: .quad __rela_iplt_start
.Lre: .quad __rela_iplt_end
.endif
.text
.Lres: addis 3,2,impl@toc@ha
 addi 3,3,impl@toc@l
 blr
.Limpl: li 3,42
 blr
.Lstart:
.ifndef DYNAMIC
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
.endif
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
        if flavor == "ld.lld" {
            for input in [&plain, &taken] {
                let rejected = case.run(flavor, &["-static", "-o", "rejected", input]);
                assert!(!rejected.status.success(), "LLD does not support declared ELFv1");
                assert!(String::from_utf8_lossy(&rejected.stderr).contains("ELFv1"));
            }
            continue;
        }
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
    // Fixed ELFv1 images retain GF_IFUNC separately from their canonical
    // descriptor. PIE still clears it, so exercise the generated descriptor
    // namespace through a real loader as well as the static-startup control.
    let loader = bald_test_support_base::cross::sysroot_path("/usr/powerpc64-linux-gnu").join("lib/ld64.so.1");
    if loader.exists() {
        let dynamic_plain =
            case.asm("powerpc64-linux-gnu", "dynamic-plain", &format!(".set DYNAMIC, 1\n{PPC64_V1_IFUNC_CALL}"));
        let dynamic_taken = case.asm(
            "powerpc64-linux-gnu",
            "dynamic-taken",
            &format!(".set DYNAMIC, 1\n.set TAKE, 1\n{PPC64_V1_IFUNC_CALL}"),
        );
        for flavor in ["ld", "ld.lld"] {
            for (name, object) in [("plain", &dynamic_plain), ("taken", &dynamic_taken)] {
                let image = format!("pie-{name}-{flavor}");
                let args = ["-pie", "--dynamic-linker=/lib64/ld64.so.1", "-o", &image, object];
                if flavor == "ld.lld" {
                    let rejected = case.run(flavor, &args);
                    assert!(!rejected.status.success(), "LLD does not support declared ELFv1");
                    assert!(String::from_utf8_lossy(&rejected.stderr).contains("ELFv1"));
                    continue;
                }
                case.link(flavor, &args);
                let out = Command::new("qemu-ppc64-static").arg(&loader).arg(case.path(&image)).output().unwrap();
                let status = out.status.code().unwrap_or(-1);
                if status != 42 {
                    failures.push(format!(
                        "{flavor}: PIE {name} exits {status}, want 42: {}",
                        String::from_utf8_lossy(&out.stderr)
                    ));
                }
            }
        }
    } else {
        eprintln!("skipping: ELFv1 PIE IFUNC coverage: {} not found", loader.display());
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
    let loader = std::env::var_os("BALD_TEST_I386_LOADER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/lib/ld-linux.so.2"));
    let emulator = std::env::var_os("BALD_TEST_I386_EMULATOR");
    if !have("clang") || !loader.is_file() {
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
        let interpreter = format!("--dynamic-linker={}", loader.display());
        case.link("ld.lld", &[&interpreter, "-o", &exe, "m.o", &lib, "-rpath", &rpath]);
        let mut run = if let Some(emulator) = &emulator {
            let mut command = Command::new(emulator);
            command.arg(case.path(&exe));
            command
        } else {
            Command::new(case.path(&exe))
        };
        let status = run.output().unwrap().status.code().unwrap_or(-1);
        if status != 42 {
            failures.push(format!("{tag}: exits {status} (-1: signal), want 42"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// A freestanding s390x static-PIE start-up that applies its own
/// `R_390_RELATIVE` and `R_390_IRELATIVE` records (as glibc's static-PIE
/// start-up does), then compares `g_ifunc` with its `--defsym` alias `ds`:
/// through the GOT and through `.data` words. Exit 0: all equal and both
/// calls return 4; 1: GOT addresses differ; 5: data words differ; 6: data
/// word differs from the GOT address; 2: a call misbehaves; 3: an
/// unexpected dynamic relocation.
const S390X_ALIAS_MAIN: &str = r#"
typedef unsigned long u64;
extern char __ehdr_start[] __attribute__((visibility("hidden")));
extern u64 _DYNAMIC[] __attribute__((visibility("hidden")));
struct rela { u64 off, info; long add; };
extern int g_ifunc(void), ds(void);
void *volatile va, *volatile vb;
int (*tg)(void) = g_ifunc, (*td)(void) = ds;
__attribute__((noreturn)) static void sys_exit(long c) {
  register long r2 __asm__("r2") = c;
  __asm__ volatile("svc 1" ::"r"(r2));
  __builtin_unreachable();
}
static void apply(u64 base, struct rela *r, u64 size) {
  for (u64 i = 0; i < size / sizeof *r; i++) {
    u64 type = r[i].info & 0xffffffff, *p = (u64 *)(base + r[i].off);
    if (type == 12) *p = base + r[i].add;
    else if (type == 61) *p = ((u64(*)(void))(base + r[i].add))();
    else sys_exit(3);
  }
}
void _start(void) {
  u64 base = (u64)__ehdr_start, rela = 0, relasz = 0, jmprel = 0, pltrelsz = 0;
  for (u64 *d = _DYNAMIC; *d; d += 2) {
    if (d[0] == 7) rela = d[1];
    if (d[0] == 8) relasz = d[1];
    if (d[0] == 23) jmprel = d[1];
    if (d[0] == 2) pltrelsz = d[1];
  }
  apply(base, (struct rela *)(base + rela), relasz);
  apply(base, (struct rela *)(base + jmprel), pltrelsz);
  va = (void *)g_ifunc;
  vb = (void *)ds;
  if (va != vb) sys_exit(1);
  if (tg != td) sys_exit(5);
  if ((void *)tg != va) sys_exit(6);
  sys_exit(g_ifunc() == 4 && ds() == 4 ? 0 : 2);
}
"#;

const S390X_IFUNC: &str = r#"
static int impl(void) { return 4; }
static void *resolve(void) { return (void *)impl; }
int g_ifunc(void) __attribute__((ifunc("resolve")));
"#;

/// Severity: wrong-output (run time: two addresses for one function).
///
/// Reference rule (LLD 23.1.1): `--defsym ds=g_ifunc` makes `ds` the same
/// symbol value as `g_ifunc`; when the IFUNC becomes canonical (its address
/// is taken by absolute words in a static PIE), both names get the one
/// `.iplt` entry: LLD 23's static PIE has both `R_390_RELATIVE` GOT slots
/// and both data words pointing at `0x14f0` and the program exits 0. GNU ld
/// 2.44 and bald's GNU mode also give one address (exit 0).
///
/// Repro: the start-up above plus `g_ifunc`, `ld.lld -pie
/// --no-dynamic-linker m.o d.o --defsym ds=g_ifunc` (no other assignment),
/// run under qemu-s390x. bald's ld.lld mode gives `ds` an `.iplt` entry of
/// its own (`g_ifunc` → 0x1210, `ds` → 0x1220): `&ds != &g_ifunc` through
/// the GOT and through data words (exit 1). The same link for x86-64,
/// AArch64, RISC-V 64 and ppc64le unifies the two names; LoongArch64 splits
/// them like s390x (data words `R_LARCH_RELATIVE 0x10050` / `0x10060`).
/// Not A34-SYMRUN2-01 (GNU mode, needs a second assignment) and not
/// A34-SYMRUN2-03 (script aliases): a lone `--defsym` alias, ld.lld mode.
///
/// Offender: ld.lld-mode canonical IFUNC slot unification for linker-defined
/// aliases (crates/bald-layout-ifunc-aliases/src/lib.rs `canonicalize`,
/// fed by crates/bald-layout-dyn-inputs/src/inputs.rs), which misses the
/// alias on s390x and LoongArch.
#[test]
fn a34_ifuncrun_03_s390x_lld_static_pie_defsym_alias_shares_the_canonical_ifunc_address() {
    if !have("clang") || !have("qemu-s390x-static") {
        eprintln!("skipping: clang/qemu-s390x-static not found");
        return;
    }
    let case = Case::new();
    for (name, src) in [("m", S390X_ALIAS_MAIN), ("d", S390X_IFUNC)] {
        std::fs::write(case.path(&format!("{name}.c")), src).unwrap();
        let out = Command::new("clang")
            .args([
                "--target=s390x-linux-gnu",
                "-O1",
                "-fPIE",
                "-ffreestanding",
                "-fno-stack-protector",
                "-fno-asynchronous-unwind-tables",
                "-c",
            ])
            .arg(format!("{name}.c"))
            .current_dir(&case.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "clang: {}", String::from_utf8_lossy(&out.stderr));
    }
    let mut failures = Vec::new();
    for flavor in ["ld", "ld.lld"] {
        let image = format!("alias-{flavor}");
        case.link(flavor, &["-pie", "--no-dynamic-linker", "m.o", "d.o", "--defsym", "ds=g_ifunc", "-o", &image]);
        let status = case.exit_status("qemu-s390x-static", &image);
        if status != 0 {
            failures.push(format!("{flavor}: exits {status} (1/5/6: `&ds != &g_ifunc`), want 0"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
