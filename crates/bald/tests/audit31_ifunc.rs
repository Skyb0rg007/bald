#![cfg(target_os = "linux")]
//! Round-31 GNU IFUNC re-sweep: exe/PIE/static/static-PIE/shared outputs on
//! x86-64, i386, AArch64, RISC-V, ARM, ppc64le and s390x (qemu), in bald's
//! GNU and ld.lld personalities against GNU ld and LLD 23, after the
//! round-19 IFUNC address-equality repairs (f87bc6614).

use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::cross::sysroot_path;
use bald_test_support_base::elf_tools::available;

/// A directory holding a bald symlink named `ld.lld`, for `--ld-path`.
fn bald_dir(dir: &Path) -> PathBuf {
    let bin = dir.join("bald-bin");
    std::fs::create_dir_all(&bin).expect("create bin dir");
    std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), bin.join("ld.lld")).expect("symlink bald");
    bin
}

struct Target {
    triple: &'static str,
    qemu: &'static str,
}

const ARM: Target = Target { triple: "arm-linux-gnueabihf", qemu: "qemu-arm-static" };
const PPC64LE: Target = Target { triple: "powerpc64le-linux-gnu", qemu: "qemu-ppc64le-static" };

impl Target {
    fn sysroot(&self) -> PathBuf {
        sysroot_path(&format!("/usr/{}", self.triple))
    }

    fn usable(&self) -> bool {
        for tool in ["clang", self.qemu] {
            if !available(tool) {
                eprintln!("skipping: {tool} is not available");
                return false;
            }
        }
        if !self.sysroot().join("lib").exists() {
            eprintln!("skipping: no {} sysroot", self.triple);
            return false;
        }
        true
    }

    /// `clang` for this target with bald's ld.lld personality as the linker.
    fn clang(&self, dir: &Path, bin: &Path) -> Command {
        let mut command = Command::new("clang");
        command
            .current_dir(dir)
            .env("BALD_CACHE", "0")
            .arg(format!("--target={}", self.triple))
            .arg("-fuse-ld=lld")
            .arg(format!("--ld-path={}", bin.join("ld.lld").display()));
        command
    }

    fn run(&self, dir: &Path, exe: &str) -> (String, bool) {
        let out = Command::new(self.qemu)
            .arg("-L")
            .arg(self.sysroot())
            .arg(format!("./{exe}"))
            .current_dir(dir)
            .env("QEMU_SET_ENV", "LD_LIBRARY_PATH=.")
            .output()
            .expect("run program");
        (
            format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)),
            out.status.success(),
        )
    }
}

fn link_ok(command: &mut Command, what: &str) {
    let out = command.output().unwrap_or_else(|error| panic!("run {what}: {error}"));
    assert!(
        out.status.success(),
        "{what} failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// An IFUNC `f` named by a data word `tab[0]` and, in another function of
/// the same file, by a direct PC-relative (ARM `R_ARM_REL32`) or TOC-relative
/// (ppc64le `R_PPC64_TOC16_HA/LO`) address computation; prints whether both
/// give one address.
const PIE_PROGRAM: &str = "#include <stdio.h>\n\
     typedef int (*fn_t)(void);\n\
     static int impl(void) { return 42; }\n\
     static fn_t res(void) { return impl; }\n\
     int f(void) __attribute__((ifunc(\"res\")));\n\
     fn_t tab[] = { f };\n\
     __attribute__((noinline)) fn_t addr(void) { return f; }\n\
     int main(void) { printf(\"eq=%d %d\\n\", addr() == tab[0], tab[0]()); return 0; }\n";

/// The same shape in a shared library, with a hidden (non-preemptible) IFUNC.
const LIBRARY: &str = "typedef int (*fn_t)(void);\n\
     static int impl(void) { return 42; }\n\
     static fn_t res(void) { return impl; }\n\
     __attribute__((visibility(\"hidden\"))) int f(void) __attribute__((ifunc(\"res\")));\n\
     fn_t tab[] = { f };\n\
     __attribute__((noinline)) fn_t addr(void) { return f; }\n\
     int check(void) { return (addr() == tab[0]) * 100 + tab[0](); }\n";

const LIBRARY_MAIN: &str = "#include <stdio.h>\n\
     int check(void);\n\
     int main(void) { printf(\"%d\\n\", check()); return 0; }\n";

/// An IFUNC whose address non-PIC code takes directly (`addr`), compared
/// with the address another (`-fPIC`) file loads from its GOT slot.
const FIXED_DEFS: &str = "typedef int (*fn_t)(void);\n\
     static int impl(void) { return 42; }\n\
     static fn_t res(void) { return impl; }\n\
     int f(void) __attribute__((ifunc(\"res\")));\n\
     __attribute__((noinline)) fn_t addr(void) { return f; }\n";

const FIXED_MAIN: &str = "#include <stdio.h>\n\
     typedef int (*fn_t)(void);\n\
     extern int f(void);\n\
     fn_t addr(void);\n\
     int main(void) { fn_t volatile p = f; printf(\"eq=%d %d\\n\", p == addr(), p()); return 0; }\n";

/// A gcc-style PIE: the IFUNC is named only by an `R_*_ABS32`/`ADDR64` data
/// word, a GOT load and a call, and is exported with `-rdynamic`.
const WORD_PROGRAM: &str = "#include <stdio.h>\n\
     static int impl(void) { return 42; }\n\
     static int (*res(void))(void) { return impl; }\n\
     int f(void) __attribute__((ifunc(\"res\")));\n\
     int (*volatile p)(void) = f;\n\
     int main(void) { printf(\"%d %d %d\\n\", f(), p(), p == f); return 0; }\n";

/// Links [`WORD_PROGRAM`] with `gcc -fuse-ld=lld -pie -rdynamic` and asserts
/// LLD 23's export of the canonical IFUNC: `STT_FUNC` at its `.iplt` entry.
fn assert_exported_word_ifunc_is_canonical(target: &Target, dir: &Path, bin: &Path) {
    let gcc = format!("{}-gcc", target.triple);
    if !available(&gcc) {
        eprintln!("skipping the gcc check: {gcc} is not available");
        return;
    }
    std::fs::write(dir.join("word.c"), WORD_PROGRAM).expect("write word.c");
    link_ok(
        Command::new(&gcc).current_dir(dir).env("BALD_CACHE", "0").arg(format!("-B{}/", bin.display())).args([
            "-fuse-ld=lld",
            "-O2",
            "-fPIE",
            "-pie",
            "-rdynamic",
            "word.c",
            "-o",
            "word",
        ]),
        "link gcc PIE",
    );
    let (stdout, ok) = target.run(dir, "word");
    assert!(ok && stdout == "42 42 1\n", "gcc PIE printed {stdout:?} (exit ok: {ok})");
    let out = Command::new(bald_test_support_base::elf_tools::readelf())
        .args(["--dyn-syms", "-W"])
        .arg(dir.join("word"))
        .output()
        .expect("run readelf");
    let symbols = String::from_utf8_lossy(&out.stdout);
    let row = symbols.lines().find(|line| line.split_whitespace().last() == Some("f")).unwrap_or("");
    if target.triple == PPC64LE.triple {
        assert!(!row.contains("localentry"), "a canonical .iplt address has no resolver local entry: {row}");
    }
    assert!(
        row.contains(" FUNC "),
        "{} -pie -rdynamic: LLD 23 makes an IFUNC named by a PIC data word canonical and exports it as \
         STT_FUNC at its .iplt entry; bald exports {row:?}",
        target.triple
    );
}

/// Links [`PIE_PROGRAM`] as a PIE and [`LIBRARY`] as a shared library with
/// bald's ld.lld personality, asserting LLD 23's single canonical address.
fn assert_pie_and_library_canonical(target: &Target, dir: &Path, bin: &Path) {
    std::fs::write(dir.join("main.c"), PIE_PROGRAM).expect("write main.c");
    std::fs::write(dir.join("lib.c"), LIBRARY).expect("write lib.c");
    std::fs::write(dir.join("m.c"), LIBRARY_MAIN).expect("write m.c");
    link_ok(
        target.clang(dir, bin).args(["-O1", "-fPIE", "-ffunction-sections", "-pie", "main.c", "-o", "prog"]),
        "link PIE",
    );
    let (stdout, ok) = target.run(dir, "prog");
    assert!(
        ok && stdout == "eq=1 42\n",
        "{} -pie: LLD 23 makes a directly addressed IFUNC canonical, so its code address and data word \
         match; bald's program printed {stdout:?} (exit ok: {ok})",
        target.triple
    );
    link_ok(
        target.clang(dir, bin).args(["-O1", "-fPIC", "-ffunction-sections", "-shared", "lib.c", "-o", "libl.so"]),
        "link library",
    );
    link_ok(target.clang(dir, bin).args(["-O1", "m.c", "-L.", "-ll", "-o", "uselib"]), "link user");
    let (stdout, ok) = target.run(dir, "uselib");
    assert!(
        ok && stdout == "142\n",
        "{} -shared: LLD 23 makes a directly addressed hidden IFUNC canonical, so its code address and \
         data word match; bald's program printed {stdout:?} (exit ok: {ok})",
        target.triple
    );
}

/// Severity: runtime. Input: compiler-generated (clang 18 / gcc armhf
/// `-O1 -fPIE -ffunction-sections` program linked `-fuse-ld=lld -pie`, the
/// same IFUNC hidden in a `-fPIC -shared` library, and `-fno-pie` code taking
/// an IFUNC's address next to `-fPIC` code loading it from the GOT, linked
/// `-no-pie`; found by the round-31 IFUNC matrix, clang PIE recipes, reduced).
///
/// ARM code addresses a `dso_local` IFUNC directly: clang's PIC code with an
/// `R_ARM_REL32` literal, non-PIC code (gcc's and clang's) with
/// `R_ARM_MOVW_ABS_NC`/`R_ARM_MOVT_ABS` (or the Thumb forms). LLD 23 treats
/// any such non-GOT, non-PLT reference to a non-preemptible IFUNC as a
/// direct reference (`HAS_DIRECT_RELOC`) and makes the IFUNC canonical in
/// every output kind: the code, the `tab[]` word (`R_ARM_RELATIVE`) and the
/// GOT slot all hold its `.iplt` entry, so the programs print `eq=1 42` (and
/// `142` from the library). bald's ld.lld personality makes an ARM IFUNC
/// canonical only for a fixed image's `R_ARM_ABS32` word (the round-19
/// addition in `bald-reloc-scan-loop`'s canonical-IFUNC condition;
/// `bald_reloc_scan::canonical_ifunc_address` lists no ARM kinds): the
/// code gets the `.iplt` stub while the data word and the GOT slot get
/// `R_ARM_IRELATIVE` (the implementation), so the function has two
/// addresses (`eq=0 42`, `42`). The PIC `R_ARM_ABS32` word alone (gcc's
/// `-fPIE` code, which loads the address from the GOT) is direct for LLD
/// too: its `-rdynamic` PIE exports `f` as `STT_FUNC` at the `.iplt` entry
/// with one `R_ARM_IRELATIVE`, where bald exports `STT_GNU_IFUNC` at the
/// resolver and resolves every word separately, so resolvers that call
/// another IFUNC run before its slot is ready (the round-31 chained-resolver
/// PIE crashes). bald's GNU personality agrees with GNU ld.
#[test]
fn lld_arm_direct_ifunc_address_is_canonical() {
    if !ARM.usable() {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let bin = bald_dir(dir.path());
    assert_pie_and_library_canonical(&ARM, dir.path(), &bin);
    assert_exported_word_ifunc_is_canonical(&ARM, dir.path(), &bin);
    std::fs::write(dir.path().join("defs.c"), FIXED_DEFS).expect("write defs.c");
    std::fs::write(dir.path().join("use.c"), FIXED_MAIN).expect("write use.c");
    link_ok(
        ARM.clang(dir.path(), &bin).args(["-O1", "-fno-pie", "-ffunction-sections", "-c", "defs.c"]),
        "compile defs.c",
    );
    link_ok(ARM.clang(dir.path(), &bin).args(["-O1", "-fPIC", "-c", "use.c"]), "compile use.c");
    link_ok(ARM.clang(dir.path(), &bin).args(["-no-pie", "defs.o", "use.o", "-o", "fixed"]), "link -no-pie");
    let (stdout, ok) = ARM.run(dir.path(), "fixed");
    assert!(
        ok && stdout == "eq=1 42\n",
        "-no-pie: LLD 23 makes an IFUNC addressed by MOVW/MOVT canonical, so the GOT slot holds the same \
         .iplt address; bald's program printed {stdout:?} (exit ok: {ok})"
    );
}

/// Severity: runtime. Input: compiler-generated (clang 18 ppc64le `-O1
/// -fPIE` program linked `-fuse-ld=lld -pie`, and the same IFUNC hidden in
/// a `-fPIC -shared` library; found by the round-31 IFUNC matrix, clang PIE
/// recipe on ppc64le, reduced).
///
/// clang addresses a `dso_local` ppc64le IFUNC TOC-relatively
/// (`addis`/`addi` with `R_PPC64_TOC16_HA`/`R_PPC64_TOC16_LO` against the
/// IFUNC itself). LLD 23 treats that non-GOT reference as direct and makes
/// the IFUNC canonical: code and the `tab[]` word (`R_PPC64_RELATIVE`) both
/// hold its PLT stub, so the programs print `eq=1 42` and `142`. bald's
/// ld.lld personality only knows the round-19 `R_PPC64_GOT_PCREL34` case
/// (`bald-reloc-scan-loop`'s canonical-IFUNC condition;
/// `bald_reloc_scan::canonical_ifunc_address` lists no PPC64 kinds): the
/// code gets the stub and the word an `R_PPC64_IRELATIVE` holding the
/// implementation (`eq=0 42`, `42`). gcc's PIC `R_PPC64_ADDR64` word is
/// direct for LLD too: its `-rdynamic` PIE exports `f` as `STT_FUNC` at the
/// stub, bald as `STT_GNU_IFUNC` at the resolver. `-no-pie` and static links
/// agree with LLD; GNU ld refuses the TOC16 relocation outright.
#[test]
fn lld_ppc64le_toc_relative_ifunc_address_is_canonical() {
    if !PPC64LE.usable() {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let bin = bald_dir(dir.path());
    assert_pie_and_library_canonical(&PPC64LE, dir.path(), &bin);
    assert_exported_word_ifunc_is_canonical(&PPC64LE, dir.path(), &bin);
}
