#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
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

    /// Exit status of `image` run under `qemu`.
    fn exit_status(&self, qemu: &str, image: &str) -> i32 {
        let out = Command::new(qemu).arg(self.path(image)).current_dir(&self.dir).output().unwrap();
        out.status.code().unwrap_or(-1)
    }
}

/// A freestanding LoongArch64 `_start` that applies its own
/// `R_LARCH_RELATIVE` records (as glibc's static-PIE start-up or ld.so
/// would), then loads `abs_ds` through the GOT and exits 0 if it reads
/// 0x5678, else 1.
const LOONGARCH_SELF_RELOCATING_START: &str = "\
\t.text
\t.globl\t_start
_start:
\tpcalau12i\t$t0, %pc_hi20(__ehdr_start)
\taddi.d\t$t0, $t0, %pc_lo12(__ehdr_start)
\tpcalau12i\t$t1, %pc_hi20(_DYNAMIC)
\taddi.d\t$t1, $t1, %pc_lo12(_DYNAMIC)
\tmove\t$t2, $zero
\tmove\t$t3, $zero
1:\tld.d\t$t4, $t1, 0
\tbeqz\t$t4, 3f
\tori\t$t5, $zero, 7
\tbne\t$t4, $t5, 2f
\tld.d\t$t2, $t1, 8
\tadd.d\t$t2, $t2, $t0
2:\tori\t$t5, $zero, 8
\tbne\t$t4, $t5, 4f
\tld.d\t$t3, $t1, 8
4:\taddi.d\t$t1, $t1, 16
\tb\t1b
3:\tadd.d\t$t3, $t3, $t2
5:\tbgeu\t$t2, $t3, 6f
\tld.w\t$t4, $t2, 8
\tori\t$t5, $zero, 3
\tbne\t$t4, $t5, 7f
\tld.d\t$t4, $t2, 0
\tld.d\t$t5, $t2, 16
\tadd.d\t$t5, $t5, $t0
\tstx.d\t$t5, $t4, $t0
7:\taddi.d\t$t2, $t2, 24
\tb\t5b
6:\tpcalau12i\t$a1, %got_pc_hi20(abs_ds)
\tld.d\t$a1, $a1, %got_pc_lo12(abs_ds)
\tlu12i.w\t$a0, 5
\tori\t$a0, $a0, 0x678
\tsub.d\t$a0, $a1, $a0
\tsltu\t$a0, $zero, $a0
\tori\t$a7, $zero, 93
\tsyscall\t0
\t.hidden\t__ehdr_start
\t.hidden\t_DYNAMIC
";

fn dynamic_relocations(image: &Path) -> String {
    let out = Command::new("llvm-readelf").args(["-rW"]).arg(image).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// on LoongArch, GNU ld 2.44 (`elfnn-loongarch.c`) and LLD 23 fill the GOT
/// slot of a non-preemptible absolute symbol with its value and emit no
/// dynamic relocation for it, whether the symbol comes from an object,
/// `--defsym abs=0x5678` or a script `abs = 0x5678;`, in `-pie` and `-static
/// -pie` alike (only GNU's x86, AArch64, RISC-V, ARM and s390x back ends
/// relocate script/`--defsym` absolutes with the image).
#[test]
fn a34_symrun_01_loongarch_gnu_static_pie_got_slot_of_a_defsym_absolute_is_not_relocated() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        eprintln!("skipping: llvm-mc/llvm-readelf not found");
        return;
    }
    let case = Case::new();
    let start = case.asm("loongarch64", "start", LOONGARCH_SELF_RELOCATING_START);
    std::fs::write(case.path("abs.t"), "abs_ds = 0x5678;\n").unwrap();
    for (output, input) in [("defsym.out", "--defsym=abs_ds=0x5678"), ("script.out", "abs.t")] {
        case.link("ld", &["-static", "-pie", "--no-dynamic-linker", "-o", output, &start, input]);
        let relocations = dynamic_relocations(&case.path(output));
        if have("qemu-loongarch64-static") {
            assert_eq!(
                case.exit_status("qemu-loongarch64-static", output),
                0,
                "{output}: the GOT load of abs_ds must read 0x5678 after start-up relocation \
                 (GNU ld 2.44 and LLD 23 do); relocations:\n{relocations}"
            );
        }
        assert!(
            !relocations.contains("R_LARCH_RELATIVE"),
            "{output}: GNU ld 2.44 leaves the absolute symbol's GOT slot unrelocated; got:\n{relocations}"
        );
    }
}

/// GNU ld 2.44 `-pie --defsym abs_ds=0x5678` writes 0x5678 to the GOT slot
/// with no dynamic relocation for ppc64le `pld 3, abs_ds@got@pcrel`
/// (`R_PPC64_GOT_PCREL34`, POWER10 PC-relative code) and for ppc32 `lwz 3,
/// abs_ds@got(30)` (`R_PPC_GOT16`); LLD 23 likewise for ppc64le.
#[test]
fn a34_symrun_01b_ppc_gnu_pie_got_slot_of_a_defsym_absolute_is_not_relocated() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        eprintln!("skipping: llvm-mc/llvm-readelf not found");
        return;
    }
    let case = Case::new();
    let ppc64 =
        case.asm("powerpc64le", "p64", ".text\n.globl _start\n_start:\n\tpld 3, abs_ds@got@pcrel(0), 1\n\tblr\n");
    let ppc32 = case.asm("powerpc", "p32", ".text\n.globl _start\n_start:\n\tlwz 3, abs_ds@got(30)\n\tblr\n");
    for (output, input) in [("p64.out", ppc64), ("p32.out", ppc32)] {
        case.link("ld", &["-pie", "--no-dynamic-linker", "--defsym=abs_ds=0x5678", "-o", output, &input]);
        let relocations = dynamic_relocations(&case.path(output));
        assert!(
            !relocations.contains("_RELATIVE"),
            "{output}: GNU ld 2.44 leaves the absolute symbol's GOT slot unrelocated; got:\n{relocations}"
        );
    }
}

/// an AArch64 position-dependent executable's data word (`R_AARCH64_ABS64`)
/// naming a shared library's protected function is linked by GNU ld 2.44
/// (canonical PLT entry, `st_value` = PLT; it may warn "direct reference to
/// protected function ... may break pointer equality") and by LLD 23 (a
/// symbolic `R_AARCH64_ABS64` dynamic relocation, which also keeps pointer
/// equality).
#[test]
fn a34_symrun_02_aarch64_gnu_data_word_naming_a_library_protected_function_links() {
    if !have("llvm-mc") {
        eprintln!("skipping: llvm-mc not found");
        return;
    }
    let case = Case::new();
    let lib =
        case.asm("aarch64", "lib", ".text\n.globl pf\n.protected pf\n.type pf,%function\npf:\n\tmov w0, #8\n\tret\n");
    let main = case.asm("aarch64", "m", ".text\n.globl _start\n_start:\n\tret\n.data\n.globl w\nw:\n\t.xword pf\n");
    case.link("ld", &["-shared", "-o", "libp.so", &lib]);
    case.link("ld.lld", &["-o", "lld.out", &main, "libp.so"]);
    case.link("ld", &["-o", "gnu.out", &main, "libp.so"]);
}

/// under `-z nocopyreloc`, GNU ld 2.44's s390x back end keeps an
/// executable's PC-relative reference to a library object as a dynamic text
/// relocation of the same type: `larl %r1, pv`, `lgrl %r2, pv` and `lgfrl
/// %r3, pv+4` become `R_390_PC32DBL pv+2` / `pv+6` (`DT_TEXTREL`), which
/// glibc's s390x `elf_machine_rela` resolves as a halfword-scaled 32-bit
/// PC-relative immediate. (LLD 23 refuses the link.)
#[test]
fn a34_symrun_03_s390x_gnu_nocopyreloc_text_relocation_keeps_pc32dbl() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        eprintln!("skipping: llvm-mc/llvm-readelf not found");
        return;
    }
    let case = Case::new();
    let lib = case.asm("s390x", "l", ".data\n.globl pv\n.type pv,@object\n.size pv,8\npv:\n\t.quad 5\n");
    let main = case.asm(
        "s390x",
        "m",
        ".text\n.globl _start\n_start:\n\tlarl %r1, pv\n\tlgrl %r2, pv\n\tlgfrl %r3, pv+4\n\tbr %r14\n",
    );
    case.link("ld", &["-shared", "-soname", "l.so", "-o", "l.so", &lib]);
    case.link("ld", &["-z", "nocopyreloc", "-o", "m.out", &main, "l.so"]);
    let relocations = dynamic_relocations(&case.path("m.out"));
    let types: Vec<&str> = relocations
        .lines()
        .filter(|line| line.contains(" pv"))
        .map(|line| line.split_whitespace().nth(2).unwrap_or(""))
        .collect();
    assert_eq!(
        types, ["R_390_PC32DBL"; 3],
        "GNU ld 2.44 keeps each larl/lgrl/lgfrl immediate as R_390_PC32DBL; got:\n{relocations}"
    );
}

/// GNU ld 2.44's x86-64 executable relaxation of a TLS-descriptor
/// local-dynamic sequence (`leaq _TLS_MODULE_BASE_@tlsdesc(%rip), %rax; call
/// *_TLS_MODULE_BASE_@tlscall(%rax)`, then `leaq x@dtpoff(%rax)`, what gcc
/// `-O2 -fPIC -mtls-dialect=gnu2` emits for two static or hidden
/// thread-locals in one function) yields `x`'s TP offset: `_TLS_MODULE_BASE_`
/// is the end of the static block (TP offset 0) and `R_X86_64_DTPOFF32` in an
/// executable's code resolves to the TP offset (`elf_x86_64_tpoff`). LLD 23
/// instead keeps the base at the block start and the field as a DTP offset;
/// either way the sum is `x@tpoff`.
#[test]
fn a34_symrun_04_x86_64_gnu_tlsdesc_local_dynamic_relaxes_to_the_tp_offset() {
    if !have("llvm-mc") {
        eprintln!("skipping: llvm-mc not found");
        return;
    }
    let case = Case::new();
    let obj = case.asm(
        "x86_64",
        "d",
        "\t.section .tdata,\"awT\",@progbits\n\t.p2align 2\na:\t.long 25\nb:\t.long 23\n\t.text\n\t.globl _start\n\
         _start:\n\tleaq _TLS_MODULE_BASE_@tlsdesc(%rip), %rax\n\tcall *_TLS_MODULE_BASE_@tlscall(%rax)\n\
         \tleaq b@dtpoff(%rax), %rdx\n\tmovq $b@tpoff, %rcx\n\txorl %edi, %edi\n\tcmpq %rcx, %rdx\n\tsetne %dil\n\
         \tmovl $60, %eax\n\tsyscall\n",
    );
    for (flavor, output, mode) in
        [("ld.lld", "lld.out", "-static"), ("ld", "static.out", "-static"), ("ld", "pie.out", "-pie")]
    {
        case.link(flavor, &[mode, "--no-dynamic-linker", "-o", output, &obj]);
        let status = Command::new(case.path(output)).status().unwrap();
        assert_eq!(
            status.code(),
            Some(0),
            "{flavor} {mode}: _TLS_MODULE_BASE_ + b@dtpoff must equal b@tpoff after LD->LE relaxation (GNU ld 2.44, LLD 23)"
        );
    }
}
