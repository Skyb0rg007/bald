#![cfg(target_os = "linux")]
//! Round-17 regression re-fuzzing: the round-14 dynamic-linking fuzzer, the
//! round-15 TLS fuzzer, the round-14 C++ EH/unwind fuzzer and the round-16
//! `--gc-sections` fuzzer re-run against the repaired binary, across
//! x86-64, i386, AArch64, ARM, RISC-V, ppc64le and s390x (qemu), in bald's
//! GNU and ld.lld personalities.

use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::cross::sysroot_path;
use bald_test_support_base::elf_tools::available;

/// A cross target: gcc driver, qemu runner and glibc sysroot.
struct Target {
    gcc: &'static str,
    qemu: &'static str,
    sysroot: &'static str,
}

const ARM: Target =
    Target { gcc: "arm-linux-gnueabihf-gcc", qemu: "qemu-arm-static", sysroot: "/usr/arm-linux-gnueabihf" };
const S390X: Target = Target { gcc: "s390x-linux-gnu-gcc", qemu: "qemu-s390x-static", sysroot: "/usr/s390x-linux-gnu" };

impl Target {
    fn usable(&self) -> bool {
        for tool in [self.gcc, self.qemu] {
            if !available(tool) {
                eprintln!("skipping: {tool} is not available");
                return false;
            }
        }
        if !sysroot_path(self.sysroot).join("lib").exists() {
            eprintln!("skipping: no sysroot {}", self.sysroot);
            return false;
        }
        true
    }

    fn gcc(&self, dir: &Path, bin: &Path, args: &[&str]) {
        let out = Command::new(self.gcc)
            .current_dir(dir)
            .env("BALD_CACHE", "0")
            .arg(format!("-B{}/", bin.display()))
            .args(args)
            .output()
            .expect("run gcc");
        assert!(out.status.success(), "{} {args:?} failed: {}", self.gcc, String::from_utf8_lossy(&out.stderr));
    }

    /// Runs `exe` under qemu with `dir` as the library path; returns stdout
    /// and whether it exited with status 0.
    fn run(&self, dir: &Path, exe: &str) -> (String, bool) {
        let out = Command::new(self.qemu)
            .current_dir(dir)
            .arg("-L")
            .arg(sysroot_path(self.sysroot))
            .args(["-E", &format!("LD_LIBRARY_PATH={}", dir.display()), exe])
            .output()
            .expect("run qemu");
        (String::from_utf8_lossy(&out.stdout).into_owned(), out.status.success())
    }
}

/// A directory holding a bald symlink named `ld`, for `gcc -B`.
fn bald_dir(dir: &Path) -> PathBuf {
    let bin = dir.join("bald-bin");
    std::fs::create_dir_all(&bin).expect("create bin dir");
    std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), bin.join("ld")).expect("symlink bald");
    bin
}

/// Builds `libl.so` (a protected IFUNC whose address the library loads from
/// its GOT) and a program calling it, with bald's GNU personality.
fn protected_ifunc_got_address(target: &Target) -> (String, bool) {
    let dir = tempfile::tempdir().expect("temp dir");
    let bin = bald_dir(dir.path());
    std::fs::write(
        dir.path().join("l.c"),
        "static int f_impl(void) { return 154; }\n\
         static void *f_res(void) { return (void *)f_impl; }\n\
         __attribute__((visibility(\"protected\"))) int f(void) __attribute__((ifunc(\"f_res\")));\n\
         void *lib_ptr(void) { int (*volatile p)(void) = f; return (void *)p; }\n\
         int lib_call(void) { return f(); }\n",
    )
    .expect("write l.c");
    std::fs::write(
        dir.path().join("m.c"),
        "#include <stdio.h>\n\
         void *lib_ptr(void);\nint lib_call(void);\n\
         int main(void) { printf(\"%d %d\\n\", lib_call(), ((int (*)(void))lib_ptr())()); return 0; }\n",
    )
    .expect("write m.c");
    target.gcc(dir.path(), &bin, &["-O1", "-fPIC", "-shared", "l.c", "-o", "libl.so"]);
    target.gcc(dir.path(), &bin, &["-O1", "m.c", "./libl.so", "-o", "prog"]);
    target.run(dir.path(), "./prog")
}

/// Severity: runtime. Input: compiler-generated (gcc `-O1 -fPIC -shared` of
/// a library defining a GNU `ifunc` with protected visibility and taking its
/// address in code; found by the round-14 dynamic-linking fuzzer re-run,
/// s390x seed 80023, reduced).
///
/// The library's `&f` is a GOT load (`lgrl` of an `R_390_GOTENT` slot on
/// s390x, `R_ARM_GOT_BREL` on ARM). s390x-linux-gnu-ld and
/// arm-linux-gnueabihf-ld 2.42 fill that slot with `R_390_GLOB_DAT f` /
/// `R_ARM_GLOB_DAT f` (the exported IFUNC symbol, resolved by ld.so to the
/// implementation), and the program prints `154 154`. bald's GNU personality
/// leaves the slot with no dynamic relocation at all (it holds the
/// unrelocated link-time address of the `.iplt` stub), so calling through
/// the pointer jumps into unmapped memory and the program dies with
/// SIGSEGV. Default-visibility IFUNCs (also with `-Bsymbolic`/
/// `-Bsymbolic-functions`), hidden ones, PIEs, and x86-64/i386/AArch64/
/// RISC-V/ppc64le are fine. Likely over-reach of the IFUNC binding repair
/// (53461258b): `Demands::got_address` (`crates/bald-reloc-scan-loop/src/
/// demands.rs`) now drops the symbol binding for a `GF_IFUNC|GF_RELAXABLE`
/// site, and on ARM/s390x no `IRELATIVE`/`RELATIVE` takes its place.
#[test]
fn gnu_protected_ifunc_got_slot_in_shared_library_is_relocated_on_arm_and_s390x() {
    let mut results = Vec::new();
    for (name, target) in [("arm", &ARM), ("s390x", &S390X)] {
        if !target.usable() {
            continue;
        }
        let (stdout, ok) = protected_ifunc_got_address(target);
        results.push((name, stdout, ok));
    }
    for (name, stdout, ok) in &results {
        assert!(
            *ok && stdout == "154 154\n",
            "{name}: GNU ld relocates the library's GOT slot for its protected IFUNC (GLOB_DAT) and \
             the program prints `154 154`; bald's program printed {stdout:?} (exit ok: {ok})"
        );
    }
}

/// Severity: rejection. Input: compiler-generated (`clang -m32 -static
/// -flto -fuse-ld=lld` of a hello-world program against Ubuntu's i386
/// glibc `libc.a`; found by the round-16 `--gc-sections` fuzzer re-run,
/// i386 ld.lld static seeds 1033/1083/2147, which linked in round 16).
///
/// i386 `libc.a` defines `__memmove_chk`/`__memset_chk` twice: in the
/// multiarch `memmove-ia32.o`/`memset-ia32.o` (which also define `memmove`/
/// `memset`, listed first in the archive index) and in the generic
/// `memmove_chk.o`/`memset_chk.o`. LLD 23 extracts the `-ia32` members for
/// `wfileops.o`'s/`strops.o`'s references and never looks at the generic
/// ones: a symbol already defined is not lazy any more, and LTO's runtime
/// libcall handling only extracts lazy *bitcode* members. bald's ld.lld
/// personality makes the same first extraction but, only when the link has
/// LTO input, later also extracts `memmove_chk.o` and `memset_chk.o` for
/// the already-defined names (its `--why-extract` lists `wfileops.o ->
/// memmove_chk.o __memmove_chk` a second time) and refuses the link with
/// `duplicate symbol: __memmove_chk`. Without `-flto`, and on x86-64,
/// bald matches LLD. The same second extraction breaks s390x static LTO
/// links (`printf_fp.o`'s `__clz_tab`, first taken from `libgcc.a(_clz.o)`,
/// is extracted again from `libc.a(mp_clz_tab.o)`: `duplicate symbol:
/// __clz_tab`; also seen in the EH fuzzer, s390x seed 6247). Likely in the
/// ld.lld post-LTO archive re-selection (`crates/bald-link-lto-plugin`,
/// `crates/bald-resolve-extract`).
#[test]
fn lld_static_i386_lto_does_not_reextract_defined_libc_chk_members() {
    if !available("clang") {
        eprintln!("skipping: clang is not available");
        return;
    }
    let libc = Command::new("clang").args(["-m32", "-print-file-name=libc.a"]).output().expect("find i386 libc");
    let libc = String::from_utf8_lossy(&libc.stdout);
    if !Path::new(libc.trim()).exists() {
        eprintln!("skipping: no i386 libc.a");
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let bin = dir.path().join("bald-bin");
    std::fs::create_dir_all(&bin).expect("create bin dir");
    let lld = bin.join("ld.lld");
    std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &lld).expect("symlink bald");
    std::fs::write(dir.path().join("h.c"), "#include <stdio.h>\nint main(void) { puts(\"hi\"); return 0; }\n")
        .expect("write h.c");
    let out = Command::new("clang")
        .current_dir(dir.path())
        .env("BALD_CACHE", "0")
        .args(["-m32", "-static", "-flto", "-O1", "-fuse-ld=lld"])
        .arg(format!("--ld-path={}", lld.display()))
        .args(["h.c", "-o", "h"])
        .output()
        .expect("run clang");
    assert!(
        out.status.success(),
        "LLD 23 links an i386 static LTO hello world against libc.a (it extracts only memmove-ia32.o \
         for __memmove_chk); bald refused it: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut command = match std::env::var_os("BALD_TEST_I386_RUNNER") {
        Some(runner) => {
            let mut command = Command::new(runner);
            command.arg(dir.path().join("h"));
            command
        }
        None => Command::new(dir.path().join("h")),
    };
    let run = command.output().expect("run program");
    assert!(run.status.success(), "i386 program failed: {}", String::from_utf8_lossy(&run.stderr));
    assert_eq!(String::from_utf8_lossy(&run.stdout), "hi\n");
}

/// Severity: runtime. Input: compiler-generated (gcc `-fPIC` objects in two
/// static libraries linked into a shared library by ld.lld in the order
/// `main.o liba.a libb.a`, where `libb.a`'s member needs a hidden helper
/// from `liba.a`: the shape of `g++ -shared -static-libstdc++
/// -static-libgcc -fuse-ld=lld`, whose `-lgcc -lgcc_eh` puts libgcc.a's
/// AArch64 outline atomics before `libgcc_eh.a`'s reference to
/// `__aarch64_cas8_acq_rel`; found by the round-14 EH fuzzer re-run,
/// aarch64 seed 6227, reduced).
///
/// LLD 23 extracts a lazy archive member whenever a later input references
/// its symbol, whatever their order, also in `-shared` links: `helper` is
/// defined in `libt.so` and `dlopen` succeeds (`42`). bald's ld.lld
/// personality leaves `helper` undefined in the shared library (an `UND`
/// `.dynsym` entry nothing will ever define, as the definition is hidden),
/// so `dlopen(RTLD_NOW)` fails with `undefined symbol: helper`. A
/// regression from c8b9086d0: `ScanOrder::blocks` (`crates/bald-resolve-
/// scan-order/src/lib.rs`) now calls `common_backward`, which in lld mode is
/// `provider < referrer`, instead of `backward` (always false in lld mode),
/// and `skip_backward` is set for every shared output without `-z defs`
/// (`crates/bald-elf-prepare/src/lib.rs`).
#[test]
fn lld_shared_library_extracts_earlier_archive_member_for_later_reference() {
    for tool in ["gcc", "ar"] {
        if !available(tool) {
            eprintln!("skipping: {tool} is not available");
            return;
        }
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path();
    let sh = |program: &str, args: &[&str]| {
        let out = Command::new(program)
            .current_dir(path)
            .env("BALD_CACHE", "0")
            .args(args)
            .output()
            .unwrap_or_else(|error| panic!("run {program}: {error}"));
        assert!(out.status.success(), "{program} {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    std::fs::write(path.join("def.c"), "__attribute__((visibility(\"hidden\"))) int helper(int x) { return x + 1; }\n")
        .expect("write def.c");
    std::fs::write(path.join("use.c"), "int helper(int);\nint user(int x) { return helper(x); }\n")
        .expect("write use.c");
    std::fs::write(path.join("main.c"), "int user(int);\nint entry(int x) { return user(x); }\n")
        .expect("write main.c");
    std::fs::write(
        path.join("dl.c"),
        "#include <dlfcn.h>\n#include <stdio.h>\n\
         int main(void) {\n\
           void *h = dlopen(\"./libt.so\", RTLD_NOW);\n\
           if (!h) { printf(\"%s\\n\", dlerror()); return 1; }\n\
           int (*e)(int) = (int (*)(int))dlsym(h, \"entry\");\n\
           printf(\"%d\\n\", e(41));\n\
           return 0;\n\
         }\n",
    )
    .expect("write dl.c");
    for name in ["def", "use", "main"] {
        sh("gcc", &["-O1", "-fPIC", "-c", &format!("{name}.c"), "-o", &format!("{name}.o")]);
    }
    sh("ar", &["rcs", "liba.a", "def.o"]);
    sh("ar", &["rcs", "libb.a", "use.o"]);
    sh("gcc", &["dl.c", "-o", "dl", "-ldl"]);
    let bin = path.join("bald-bin");
    std::fs::create_dir_all(&bin).expect("create bin dir");
    let lld = bin.join("ld.lld");
    std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &lld).expect("symlink bald");
    sh(lld.to_str().expect("utf-8 path"), &["-shared", "main.o", "liba.a", "libb.a", "-o", "libt.so"]);
    let run = Command::new(path.join("dl")).current_dir(path).output().expect("run dl");
    assert_eq!(
        String::from_utf8_lossy(&run.stdout),
        "42\n",
        "LLD 23 extracts liba.a(def.o) for libb.a(use.o)'s reference in a -shared link; bald left \
         `helper` undefined in libt.so"
    );
}

const DEAD_CIE_ASM: &str = r#".text
.globl _start
_start: ret
.section .text.dead,"ax",@progbits
.globl dead
.type dead,@function
dead:
.cfi_startproc
.cfi_personality 0x1b, personality
ret
.cfi_endproc
"#;
const WEAK_PERSONALITY_ASM: &str = r#".section .text.personality,"ax",@progbits
.weak personality
.type personality,@function
personality: ret
"#;
const PARTIAL_CONSTRUCTOR_ASM: &str = r#".text
.globl _start
_start: ret
.section .text.init_fn,"ax",@progbits
.globl init_fn
init_fn: ret
.section .init_array,"aw",@init_array
.quad init_fn
"#;
const PARTIAL_CONSTRUCTOR_SCRIPT: &str = r#"SECTIONS {
  .text : { *(.text) }
  .text.init_fn : { *(.text.init_fn) }
  .init_array : { *(.init_array) }
}
"#;

fn gc_command(dir: &Path, program: &Path, args: &[&str]) -> String {
    let out = Command::new(program)
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("run {}: {error}", program.display()));
    assert!(out.status.success(), "{} {args:?}: {}", program.display(), String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn gc_flavors(dir: &Path) -> [(PathBuf, &'static str, bool); 2] {
    let bin = bald_dir(dir);
    let lld = bin.join("ld.lld");
    std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &lld).expect("symlink bald lld");
    [(bin.join("ld"), "ld.bfd", false), (lld, "ld.lld", true)]
}

fn gc_tools() -> bool {
    for tool in ["clang", "ld.bfd", "ld.lld", "nm", "readelf"] {
        if !available(tool) {
            eprintln!("skipping: {tool} is not available");
            return false;
        }
    }
    true
}

/// Direct undefined CIE personalities resolve to another object's weak
/// definition. GNU follows the dead FDE and drops the personality; LLD roots
/// the direct CIE reference even when no function using that CIE survives.
#[test]
fn direct_cie_personalities_of_dead_fdes_follow_the_linker_flavor() {
    if !gc_tools() {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path();
    for (name, source) in [("cie", DEAD_CIE_ASM), ("personality", WEAK_PERSONALITY_ASM)] {
        std::fs::write(path.join(format!("{name}.s")), source).expect("write assembly");
        gc_command(
            path,
            Path::new("clang"),
            &["--target=x86_64-linux-gnu", "-c", &format!("{name}.s"), "-o", &format!("{name}.o")],
        );
    }
    for (bald, reference, keep_personality) in gc_flavors(path) {
        for (linker, output) in [(Path::new(reference), "reference"), (bald.as_path(), "bald")] {
            gc_command(
                path,
                linker,
                &["-m", "elf_x86_64", "--gc-sections", "-e", "_start", "cie.o", "personality.o", "-o", output],
            );
            let symbols = gc_command(path, Path::new("nm"), &["--defined-only", output]);
            let contains = |name| symbols.lines().any(|line| line.split_whitespace().last() == Some(name));
            assert!(contains("_start"), "{} lost the entry: {symbols}", linker.display());
            assert!(!contains("dead"), "{} retained the dead FDE's function: {symbols}", linker.display());
            assert_eq!(
                contains("personality"),
                keep_personality,
                "{} must follow {reference}'s direct-CIE rooting policy: {symbols}",
                linker.display()
            );
        }
    }
}

/// Constructor arrays are roots of `-r --gc-sections`, including when a
/// replacing script has no KEEP. Separate code output sections ensure the
/// constructor cannot survive merely by sharing the entry's live section.
#[test]
fn partial_gc_keeps_constructor_arrays_and_separate_constructor_targets_in_both_flavors() {
    if !gc_tools() {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path();
    std::fs::write(path.join("constructors.s"), PARTIAL_CONSTRUCTOR_ASM).expect("write assembly");
    std::fs::write(path.join("script.ld"), PARTIAL_CONSTRUCTOR_SCRIPT).expect("write script");
    gc_command(
        path,
        Path::new("clang"),
        &["--target=x86_64-linux-gnu", "-c", "constructors.s", "-o", "constructors.o"],
    );
    for (bald, reference, _) in gc_flavors(path) {
        for (linker, output) in [(Path::new(reference), "reference.o"), (bald.as_path(), "bald.o")] {
            gc_command(
                path,
                linker,
                &[
                    "-m",
                    "elf_x86_64",
                    "-r",
                    "--gc-sections",
                    "-u",
                    "_start",
                    "-T",
                    "script.ld",
                    "constructors.o",
                    "-o",
                    output,
                ],
            );
            let sections = gc_command(path, Path::new("readelf"), &["-SW", output]);
            for name in [".text", ".text.init_fn", ".init_array"] {
                assert!(
                    sections.lines().any(|line| line.split_whitespace().any(|word| word == name)),
                    "{} dropped {name}: {sections}",
                    linker.display()
                );
            }
            let symbols = gc_command(path, Path::new("nm"), &["--defined-only", output]);
            assert!(
                symbols.lines().any(|line| line.split_whitespace().last() == Some("init_fn")),
                "{} lost the constructor: {symbols}",
                linker.display()
            );
            let relocations = gc_command(path, Path::new("readelf"), &["-rW", output]);
            assert!(relocations.contains("init_fn"), "{} lost the array's target relocation", linker.display());
        }
    }
}
