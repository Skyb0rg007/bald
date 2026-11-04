#![cfg(target_os = "linux")]
//! Round-10 audit of bald's less common ELF targets (riscv32, LoongArch,
//! 32-bit PowerPC, SPARC V9, m68k and the big-endian AArch64/ARM/PowerPC
//! forms): freestanding programs from GCC and Clang run under qemu-user and
//! compared with LLD 23 and GNU ld.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::elf_tools::available;

fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("run {what}: {error}"));
    assert!(
        out.status.success(),
        "{what} failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// A GCC that emits 32-bit PowerPC secure-PLT code: Debian/Ubuntu's
/// `powerpc-linux-gnu-gcc`, or the biarch powerpc64 compiler with `-m32`.
fn ppc32_gcc() -> Option<(&'static str, &'static [&'static str])> {
    if available("powerpc-linux-gnu-gcc") {
        return Some(("powerpc-linux-gnu-gcc", &[]));
    }
    ["powerpc64-linux-gnu-gcc", "powerpc64-linux-gnu-gcc-13"]
        .into_iter()
        .find(|gcc| available(gcc))
        .map(|gcc| (gcc, &["-m32"][..]))
}

fn qemu(candidates: &[&'static str]) -> Option<&'static str> {
    candidates.iter().copied().find(|q| available(q))
}

/// bald invoked through a symlink called `personality`.
fn bald(dir: &Path, personality: &str, args: &[&str]) -> Output {
    let link = dir.join(personality);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &link).expect("symlink bald");
    }
    Command::new(&link)
        .env("BALD_CACHE", "0")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("run bald ({personality}): {error}"))
}

fn exit_code(qemu: &str, exe: &Path) -> Option<i32> {
    let out = Command::new("timeout").arg("10").arg(qemu).arg(exe).output().expect("run qemu");
    out.status.code()
}

/// A freestanding 32-bit PowerPC program: `counter` is read with the
/// general-dynamic model from PIC code; `_start` sets up the thread pointer
/// (r2 = block + 0x7000) and exits with the value read.
const PPC32_GD_PROGRAM: &str = r#"
__thread int counter = 42;
static char block[256] __attribute__((aligned(16)));
void *__tls_get_addr(unsigned *ti) { return block + ti[1] + 0x8000; }
__attribute__((noinline)) int get(void) { return counter; }
__attribute__((noinline, noreturn)) void sys_exit(int code) {
  __asm__ volatile("mr 3,%0\n\tli 0,1\n\tsc" :: "r"(code) : "r0", "r3", "memory");
  for (;;) {}
}
void _start(void) {
  *(int *)block = 42;
  __asm__ volatile("mr 2,%0" :: "r"(block + 0x7000));
  sys_exit(get());
}
"#;

fn ppc32_object(dir: &Path, gcc: (&str, &[&str]), flags: &[&str]) -> PathBuf {
    let src = dir.join("gd.c");
    std::fs::write(&src, PPC32_GD_PROGRAM).expect("write source");
    let obj = dir.join("gd.o");
    run_ok(
        Command::new(gcc.0)
            .args(gcc.1)
            .args(["-O2", "-ffreestanding", "-nostdlib", "-fno-stack-protector", "-c"])
            .args(flags)
            .arg(&src)
            .arg("-o")
            .arg(&obj),
        gcc.0,
    );
    obj
}

/// Severity: runtime. Input: compiler-generated.
///
/// GCC's inline-PLT calls (`-fno-plt`, `-mlongcall`) to `__tls_get_addr`
/// put an `R_PPC_TLSGD` marker on every instruction of the
/// `addis r11,r30,x@plt@ha; lwz r11,x@plt@l(r11); mtctr r11; bctrl`
/// sequence, next to the `R_PPC_PLT16_*` fields, besides the
/// `addi r3,r31,x@got@tlsgd` argument. GNU ld (2.42 here) relaxes the whole
/// sequence to local-exec in an executable and the program reads 42, as it
/// does when bald's GNU personality links it. LLD 23 does not support the
/// inline-PLT relocations and refuses the input ("unknown relocation").
///
/// bald's ld.lld personality accepts it and applies its `bl
/// __tls_get_addr` local-exec rewrite to each marked instruction: the
/// `addi` becomes `addis r3,r2,hi`, the `lwz` `addi r3,r3,lo` and the
/// `mtctr` and `bctrl` each another `addi r3,r3,lo` (the `addis` keeps an
/// `addi` patched by the PLT16_HA field). The thread-pointer offset is added
/// three times, so the static executable reads the wrong word (0 here).
/// It should either relax the sequence correctly or refuse it, as LLD does.
/// Likely in crates/bald-output-apply-ppc32 (the `local_tls` rewrite) and
/// the ppc32 TLS scan.
#[test]
fn ppc32_lld_inline_plt_tls_gd_sequence_is_not_relaxed_into_wrong_code() {
    let Some(gcc) = ppc32_gcc() else {
        eprintln!("skipping: no 32-bit PowerPC GCC");
        return;
    };
    let Some(qemu) = qemu(&["qemu-ppc-static", "qemu-ppc"]) else {
        eprintln!("skipping: no qemu-ppc");
        return;
    };
    for flag in ["-fno-plt", "-mlongcall"] {
        let dir = tempfile::tempdir().expect("tempdir");
        let obj = ppc32_object(dir.path(), gcc, &["-fPIC", flag]);
        let obj = obj.to_str().expect("utf-8 path");

        // Control: bald's GNU personality runs it correctly.
        let gnu = bald(dir.path(), "ld", &["-z", "noexecstack", obj, "-o", "gnu.exe"]);
        assert!(gnu.status.success(), "GNU personality link failed: {}", String::from_utf8_lossy(&gnu.stderr));
        assert_eq!(exit_code(qemu, &dir.path().join("gnu.exe")), Some(42), "{flag}: GNU personality control");

        let lld = bald(dir.path(), "ld.lld", &["-z", "noexecstack", obj, "-o", "lld.exe"]);
        if !lld.status.success() {
            // Refusing the inline-PLT form, as LLD 23 does, is acceptable.
            continue;
        }
        assert_eq!(
            exit_code(qemu, &dir.path().join("lld.exe")),
            Some(42),
            "{flag}: ld.lld personality relaxed the inline-PLT general-dynamic sequence into code that reads the \
             wrong thread-local word"
        );
    }
}
