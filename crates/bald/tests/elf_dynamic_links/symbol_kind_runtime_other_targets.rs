#![cfg(target_os = "linux")]
//! Audit 34, SYMRUN2 (round 12, strict criteria): the SYMRUN run-time matrix
//! (symbol kind x reference form x output kind) extended to the targets
//! round 10 skipped -- ppc64 big-endian ELFv1 (glibc) and ELFv2
//! (freestanding), ppc32 secure-PLT, sparc64, m68k, sh4 (glibc) and sh4eb,
//! riscv32, aarch64_be and armeb BE8 (freestanding, self-relocating start-up)
//! -- and to new dimensions: COMMON symbols (also `-r -d`), `.symver`
//! default and non-default versions referenced from an executable and a
//! second library, copy-relocated arrays referenced with addends from code
//! and data, protected/hidden function pointers compared across three
//! modules, `--defsym` aliases of library symbols, and `-z nocopyreloc` /
//! `-z noextern-protected-data`. Each test here is a minimized divergence
//! that runs under qemu-user without a sysroot.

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

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.path(name), text).unwrap();
    }

    /// Assemble `source` for `triple` with LLVM MC into `name`.o.
    fn asm(&self, triple: &str, name: &str, source: &str) -> String {
        self.write(&format!("{name}.s"), source);
        let obj = format!("{name}.o");
        let out = Command::new("llvm-mc")
            .args(["-filetype=obj", "-triple", triple, &format!("{name}.s"), "-o", &obj])
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
        obj
    }

    /// Compile freestanding C `source` for `target` with clang into `name`.o.
    fn cc(&self, target: &str, name: &str, source: &str) -> String {
        self.write(&format!("{name}.c"), source);
        let obj = format!("{name}.o");
        let out = Command::new("clang")
            .args([
                &format!("--target={target}"),
                "-O1",
                "-fPIE",
                "-ffreestanding",
                "-fno-stack-protector",
                "-fno-asynchronous-unwind-tables",
                "-c",
                &format!("{name}.c"),
                "-o",
                &obj,
            ])
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "clang: {}", String::from_utf8_lossy(&out.stderr));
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

    /// Exit status of `image` run under `qemu`.
    fn exit_status(&self, qemu: &str, image: &str) -> i32 {
        let out = Command::new(qemu).arg(self.path(image)).current_dir(&self.dir).output().unwrap();
        out.status.code().unwrap_or(-1)
    }
}

/// A freestanding s390x static-PIE start-up that applies its own
/// `R_390_RELATIVE` and `R_390_IRELATIVE` records (as glibc's static-PIE
/// start-up or ld.so would), then compares the addresses of `g_ifunc` and of
/// its alias `ds` (both loaded through the GOT). Exit 0: equal and both
/// calls return 4; 1: the two addresses differ; 2: a call misbehaves;
/// 3: an unexpected dynamic relocation.
const S390X_IFUNC_ALIAS_MAIN: &str = r#"
typedef unsigned long u64;
extern char __ehdr_start[] __attribute__((visibility("hidden")));
extern u64 _DYNAMIC[] __attribute__((visibility("hidden")));
struct rela { u64 off, info; long add; };
extern int g_ifunc(void), ds(void);
void *volatile va, *volatile vb;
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
  sys_exit(g_ifunc() == 4 && ds() == 4 ? 0 : 2);
}
"#;

const S390X_IFUNC_DEFINITION: &str = r#"
static int impl(void) { return 4; }
static void *resolve(void) { return (void *)impl; }
int g_ifunc(void) __attribute__((ifunc("resolve")));
"#;

/// Severity: wrong-output (run time: two addresses for one function).
/// Category A.
///
/// Reference rule: a `--defsym ds=g_ifunc` alias names the same function as
/// the IFUNC, so `&ds == &g_ifunc` must hold (C requires one address per
/// function, and the alias is the same symbol definition). GNU ld 2.44
/// gives the alias the IFUNC's own value and type (`IFUNC` at the
/// resolver), so in a PIE or static PIE both GOT slots get the same
/// `R_390_IRELATIVE` and the program exits 0. bald's GNU mode does too --
/// until any other numeric `--defsym` (here an unrelated, unreferenced
/// `--defsym abs=0x5678`) or a linker script assignment is present: then
/// the alias is evaluated as a script symbol, gets an IPLT slot of its own,
/// and its value becomes that `.iplt` stub (`FUNC` in `.iplt`), while
/// `g_ifunc`'s GOT slot holds the resolver's result. The program reads two
/// different addresses for the one function (exit 1).
///
/// Seen in the glibc matrix (`refs.c` with `--defsym ds_g_ifunc=g_ifunc`
/// next to `--defsym abs_ds=0x5678`) as `ds_g_ifunc: code:NE dw:NE ro:NE`
/// for every GOT and data-word reference on s390x and sparc64 PIEs, ppc32
/// and LoongArch64 PIEs (where GNU ld itself fails these links, the C rule
/// decides), and ppc64 ELFv1 static executables (GNU ld 2.44: `eq`).
/// x86-64, AArch64, ARM, RISC-V and ppc64le PIEs are unaffected because
/// their GOT slots for both names hold the resolver's result.
///
/// Repro: `m.c` + `d.c` below, `ld -pie --no-dynamic-linker m.o d.o
/// --defsym ds=g_ifunc --defsym abs=0x5678`, run under qemu-s390x.
///
/// Offender: `crates/bald-layout-dyn-inputs/src/inputs.rs` (GNU-mode IPLT
/// slot sharing keys only `Definition::Section` globals, so the
/// `LinkerDefined` script alias gets `iplt.try_add` of its own) together
/// with `crates/bald-layout-assign-values/src/lib.rs` (a script symbol with
/// an IPLT slot takes the stub address as its value);
/// `crates/bald-script-symbol-types/src/lib.rs` `script_symbols_observed`
/// is where the presence of any other script assignment turns the plain
/// `--defsym` alias into a typed `ScriptSymbol`.
#[test]
fn a34_symrun2_01_s390x_gnu_pie_defsym_alias_of_an_ifunc_keeps_its_address() {
    if !have("clang") || !have("qemu-s390x-static") {
        eprintln!("skipping: clang/qemu-s390x-static not found");
        return;
    }
    let case = Case::new();
    let main = case.cc("s390x-linux-gnu", "m", S390X_IFUNC_ALIAS_MAIN);
    let ifunc = case.cc("s390x-linux-gnu", "d", S390X_IFUNC_DEFINITION);
    let common = ["-pie", "--no-dynamic-linker", &main, &ifunc, "--defsym", "ds=g_ifunc"];
    case.link("ld", &[&common[..], &["-o", "plain.out"]].concat());
    assert_eq!(case.exit_status("qemu-s390x-static", "plain.out"), 0, "control: alias alone");
    case.link("ld", &[&common[..], &["--defsym", "abs=0x5678", "-o", "abs.out"]].concat());
    assert_eq!(
        case.exit_status("qemu-s390x-static", "abs.out"),
        0,
        "&ds must equal &g_ifunc for `--defsym ds=g_ifunc` (GNU ld 2.44: exit 0); an unrelated \
         `--defsym abs=0x5678` must not give the alias an IPLT stub address of its own"
    );
}

/// A freestanding RISC-V 32 static-PIE start-up that applies its own
/// `R_RISCV_RELATIVE` records, then checks two pointer words: `alias`
/// (a script alias of `target`) and `__start_items`. Exit 0 when both hold
/// the run-time addresses, bit 0 / bit 1 set when one of them is wrong.
const RISCV32_WORDS: &str = "\
\t.text
\t.globl\t_start
_start:
\tlla\tt0, __ehdr_start
\tlla\tt1, _DYNAMIC
\tli\tt2, 0
\tli\tt3, 0
1:\tlw\tt4, 0(t1)
\tbeqz\tt4, 3f
\tli\tt5, 7
\tbne\tt4, t5, 2f
\tlw\tt2, 4(t1)
\tadd\tt2, t2, t0
2:\tli\tt5, 8
\tbne\tt4, t5, 4f
\tlw\tt3, 4(t1)
4:\taddi\tt1, t1, 8
\tj\t1b
3:\tadd\tt3, t3, t2
5:\tbgeu\tt2, t3, 6f
\tlw\tt4, 4(t2)
\tli\tt5, 3
\tbne\tt4, t5, 7f
\tlw\tt4, 0(t2)
\tlw\tt5, 8(t2)
\tadd\tt5, t5, t0
\tadd\tt4, t4, t0
\tsw\tt5, 0(t4)
7:\taddi\tt2, t2, 12
\tj\t5b
6:\tlla\ta1, word
\tlw\ta1, 0(a1)
\tlla\ta2, target
\tsub\ta0, a1, a2
\tsnez\ta0, a0
\tlla\ta1, word
\tlw\ta1, 4(a1)
\tlla\ta2, item
\tsub\ta1, a1, a2
\tsnez\ta1, a1
\tslli\ta1, a1, 1
\tor\ta0, a0, a1
\tli\ta7, 93
\tecall
\t.globl\ttarget
\t.type\ttarget, @function
target:
\tret
\t.hidden\t__ehdr_start
\t.hidden\t_DYNAMIC
\t.data
\t.p2align 2
word:
\t.word\talias
\t.word\t__start_items
\t.section items,\"aw\"
\t.p2align 2
item:
\t.word\t42
";

/// Severity: build break (valid link refused). Category D.
///
/// Reference rule: on RV32, `R_RISCV_32` is the pointer-sized absolute
/// word: in a PIE, static PIE or shared library GNU ld 2.44 (`-m
/// elf32lriscv`) and LLD 23 turn it into `R_RISCV_RELATIVE` (or a symbolic
/// `R_RISCV_32` for a preemptible name), exactly as `R_RISCV_64` on RV64.
/// Both link the repro below (script `alias = target;` and a `.word
/// __start_items`) and the program exits 0 under qemu-riscv32.
///
/// bald, in both personalities, refuses every RV32 position-independent
/// link with such a word naming a linker-defined symbol -- a script or
/// `--defsym` assignment, or `__start_`/`__stop_` section bounds: "R_RISCV_32
/// against `__start_items` cannot be used in a position-independent output;
/// recompile with -fPIC". The post-evaluation "narrow script field" check
/// treats `R_RISCV_32` as narrower than a pointer for every RISC-V target.
/// In the freestanding riscv32 matrix this blocks every `-static -pie`
/// cell (the `.sdata` pointer words to `ds_g_func`, `__start_symrun`).
///
/// Offender: `crates/bald-layout-assign-relocs/src/script_fields.rs`
/// `validate` (`primary = R_RISCV_32` when `arch.is_riscv()`; it should only
/// be the narrow field on RV64, i.e. when `arch.word_size() == 8`).
#[test]
fn a34_symrun2_02_riscv32_pic_word_naming_a_linker_defined_symbol_links_and_runs() {
    if !have("llvm-mc") {
        eprintln!("skipping: llvm-mc not found");
        return;
    }
    let case = Case::new();
    let obj = case.asm("riscv32", "rv", RISCV32_WORDS);
    // The shared cell must bind its direct PC-relative code target locally:
    // both LLD 18 and 23 reject PCREL_HI20 to a preemptible target. The
    // linker-defined pointer words remain the subject of this regression.
    let shared_obj = case.asm("riscv32", "rv-shared", &format!("{RISCV32_WORDS}\n.hidden target\n"));
    case.write("alias.t", "alias = target;\n");
    for flavor in ["ld", "ld.lld"] {
        let image = format!("{flavor}.out");
        case.link(flavor, &["-static", "-pie", "--no-dynamic-linker", "-o", &image, &obj, "alias.t"]);
        if have("qemu-riscv32-static") {
            assert_eq!(
                case.exit_status("qemu-riscv32-static", &image),
                0,
                "{flavor}: both words must hold their run-time addresses (GNU ld 2.44 and LLD 23: exit 0)"
            );
        }
        case.link(flavor, &["-shared", "-o", &format!("{flavor}.so"), &shared_obj, "alias.t"]);
    }
}

/// A freestanding ppc64 big-endian ELFv1 program: `_start` (a descriptor in
/// `.opd`) calls `alias`, a script alias of the function `target`, which
/// returns 0 in r3; `_start` then exits with r3.
const PPC64_ELFV1_ALIAS_CALL: &str = "\
\t.abiversion 1
\t.section .opd,\"aw\"
\t.p2align 3
\t.globl _start
_start:
\t.quad .L_start, .TOC.@tocbase, 0
\t.globl target
target:
\t.quad .Ltarget, .TOC.@tocbase, 0
\t.text
.L_start:
\tbl alias
\tnop
\tli 0, 1
\tsc
.Ltarget:
\tli 3, 0
\tblr
";

/// Severity: wrong-output (run time: crash). Category A.
///
/// Reference rule (ppc64 ELFv1 ABI): a function symbol's value is its
/// `.opd` descriptor, and `bl` to it must branch to the descriptor's code
/// address. An alias assigned in a script (`alias = target;`, or
/// `--defsym alias=target` next to any other script assignment) names the
/// same descriptor, so `bl alias` enters `target`'s code. GNU ld 2.44 and
/// bald's GNU mode link the repro below to a program that exits 0. LLD 23
/// refuses every ELFv1 input ("ABI version 1 is not supported"), so it is
/// no reference here; bald's ld.lld mode accepts the link but branches to
/// the descriptor itself (data in `.opd`): SIGSEGV under qemu-ppc64. In
/// the glibc ppc64 matrix every ld.lld-mode program crashes this way at the
/// first call to `ds_g_func` (`--defsym ds_g_func=g_func` next to `--defsym
/// abs_ds=0x5678`), in non-PIE, PIE and static output.
///
/// Repro: `ld.lld -static -o v1 v1.o alias.t` with `alias.t` = `alias =
/// target;` (or `--defsym alias=target --defsym abs=1`), run under
/// qemu-ppc64.
///
/// Offender: `crates/bald-script-symbol-types/src/lib.rs`
/// `script_symbols_observed` records `ScriptSymbol::alias` only in GNU mode
/// (`Expr::Sym(target) if !ld_lld`), and
/// `crates/bald-ppc64-calls/src/lib.rs` `Calls::descriptor_address` finds
/// the descriptor of a linker-defined symbol only through that alias, so in
/// ld.lld mode it returns `None` and the call keeps the descriptor address.
#[test]
fn a34_symrun2_03_ppc64_elfv1_lld_call_through_a_script_alias_enters_the_code() {
    if !have("llvm-mc") {
        eprintln!("skipping: llvm-mc not found");
        return;
    }
    let case = Case::new();
    let obj = case.asm("powerpc64", "v1", PPC64_ELFV1_ALIAS_CALL);
    case.write("alias.t", "alias = target;\n");
    for flavor in ["ld", "ld.lld"] {
        let image = format!("{flavor}.out");
        let args = ["-static", "-o", &image, &obj, "alias.t"];
        if flavor == "ld.lld" {
            let rejected = case.run(flavor, &args);
            assert!(!rejected.status.success(), "LLD does not support declared ELFv1");
            assert!(String::from_utf8_lossy(&rejected.stderr).contains("ELFv1"));
            continue;
        }
        case.link(flavor, &args);
        if have("qemu-ppc64-static") {
            assert_eq!(
                case.exit_status("qemu-ppc64-static", &image),
                0,
                "{flavor}: `bl alias` must enter target's code, not its .opd descriptor \
                 (GNU ld 2.44: exit 0)"
            );
        }
    }
}

/// Severity: build break (valid link refused). Category D.
///
/// Reference rule: GNU ld documents `INHIBIT_COMMON_ALLOCATION` as "omit the
/// assignment of addresses to common symbols even for a non-relocatable
/// output file", and GNU ld 2.44 accepts it in a linker script given as an
/// input file for executables and `-r` alike (only the `--no-define-common`
/// option, and a `-T` script parsed with the options, get "may not be used
/// without -shared"). With it, an executable's `.comm cm_y` stays
/// undefined and binds to a shared library's `cm_y = 7`: the repro PIE
/// exits 0 natively; without the script it allocates its own zeroed
/// `cm_y` and exits 7. In `-r` output the common is kept (`C`), as without
/// the script.
///
/// bald's GNU mode refuses both links: "inh.t: INHIBIT_COMMON_ALLOCATION
/// requires -shared".
///
/// Offender: `crates/bald-args-implicit-directives/src/lib.rs` `apply`
/// (`if elf.linking.no_define_common && !common.shared { bail!(...) }`).
#[test]
fn a34_symrun2_04_gnu_inhibit_common_allocation_input_script_links_an_executable_and_r() {
    if !have("llvm-mc") || !cfg!(target_arch = "x86_64") {
        eprintln!("skipping: llvm-mc not found or not an x86-64 host");
        return;
    }
    let case = Case::new();
    let lib =
        case.asm("x86_64", "lib", "\t.data\n\t.globl cm_y\n\t.type cm_y,@object\n\t.size cm_y,4\ncm_y:\t.long 7\n");
    let main = case.asm(
        "x86_64",
        "main",
        "\t.text\n\t.globl _start\n_start:\n\tmovq cm_y@GOTPCREL(%rip), %rax\n\tmovl (%rax), %edi\n\
         \txorl $7, %edi\n\tmovl $60, %eax\n\tsyscall\n\t.comm cm_y,4,4\n",
    );
    case.write("inh.t", "INHIBIT_COMMON_ALLOCATION\n");
    case.link("ld", &["-shared", "-soname", "libcm.so", "-o", "libcm.so", &lib]);
    case.link("ld", &["-r", "-o", "main.r.o", &main, "inh.t"]);
    case.link(
        "ld",
        &["-pie", "--dynamic-linker", "/lib64/ld-linux-x86-64.so.2", "-o", "main.out", &main, "inh.t", "libcm.so"],
    );
    let out = Command::new(case.path("main.out")).env("LD_LIBRARY_PATH", &case.dir).output().unwrap();
    assert_eq!(out.status.code(), Some(0), "cm_y must bind to libcm.so's 7 (GNU ld 2.44: exit 0)");
}
