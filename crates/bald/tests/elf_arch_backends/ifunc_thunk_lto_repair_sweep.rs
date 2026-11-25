#![cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::cross::sysroot_path;
use bald_test_support_base::elf_tools::available;

fn tools(names: &[&str]) -> bool {
    for name in names {
        if !available(name) {
            eprintln!("skipping: {name} is not available");
            return false;
        }
    }
    true
}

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

/// A directory holding bald symlinks named `ld` and `ld.lld`, for `gcc -B`.
fn bald_dir(dir: &Path) -> PathBuf {
    let bin = dir.join("bald-bin");
    std::fs::create_dir_all(&bin).expect("create bin dir");
    for name in ["ld", "ld.lld"] {
        std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), bin.join(name)).expect("symlink bald");
    }
    bin
}

struct Target {
    gcc: &'static str,
    qemu: Option<(&'static str, &'static str)>,
}

impl Target {
    fn usable(&self) -> bool {
        if !tools(&[self.gcc]) {
            return false;
        }
        if let Some((qemu, sysroot)) = self.qemu
            && (!tools(&[qemu]) || !sysroot_path(sysroot).join("lib").exists())
        {
            eprintln!("skipping: no {qemu} sysroot");
            return false;
        }
        true
    }

    fn gcc(&self, dir: &Path, bin: &Path) -> Command {
        let mut command = Command::new(self.gcc);
        command.current_dir(dir).env("BALD_CACHE", "0").arg(format!("-B{}/", bin.display()));
        command
    }

    /// Runs `exe`, returning its stdout and stderr, and whether it exited
    /// successfully.
    fn run(&self, dir: &Path, exe: &str) -> (String, bool) {
        let mut command = match self.qemu {
            Some((qemu, sysroot)) => {
                let mut command = Command::new(qemu);
                command.arg("-L").arg(sysroot_path(sysroot)).arg(format!("./{exe}"));
                command
            }
            None => Command::new(format!("./{exe}")),
        };
        let out = command.current_dir(dir).env_remove("LD_LIBRARY_PATH").output().expect("run program");
        (
            format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)),
            out.status.success(),
        )
    }
}

const ARM: Target =
    Target { gcc: "arm-linux-gnueabihf-gcc", qemu: Some(("qemu-arm-static", "/usr/arm-linux-gnueabihf")) };
const X86_64: Target = Target { gcc: "gcc", qemu: None };

/// A program whose IFUNC `f` is named by a data word `tab[0]` and loaded
/// from the GOT (`-fPIC`) as `p`; prints whether both hold one address.
const IFUNC_WORD_AND_GOT: &str = "#include <stdio.h>\n\
     typedef void (*fn_t)(void);\n\
     static void impl(void) { puts(\"impl\"); }\n\
     static fn_t res(void) { return impl; }\n\
     void f(void) __attribute__((ifunc(\"res\")));\n\
     fn_t tab[] = { f };\n\
     int main(void) {\n\
       fn_t volatile p = f;\n\
       printf(\"eq=%d\\n\", p == tab[0]);\n\
       p(); tab[0]();\n\
       return 0;\n\
     }\n";

fn ifunc_word_and_got(target: &Target, flags: &[&str]) -> (String, bool) {
    let dir = tempfile::tempdir().expect("temp dir");
    let bin = bald_dir(dir.path());
    std::fs::write(dir.path().join("main.c"), IFUNC_WORD_AND_GOT).expect("write main.c");
    run_ok(target.gcc(dir.path(), &bin).args(["-O1", "-fPIC"]).args(flags).args(["main.c", "-o", "prog"]), "link");
    target.run(dir.path(), "prog")
}

/// In a fixed-address ARM executable LLD 23 makes an IFUNC that a data word
/// (`R_ARM_ABS32 f`) names canonical: the word and the `R_ARM_GOT_BREL` GOT
/// slot both hold the `.iplt` entry, so `p == tab[0]` and the program prints
/// `eq=1`.
#[test]
fn arm_lld_fixed_executable_ifunc_got_slot_matches_its_canonical_data_word() {
    if !ARM.usable() {
        return;
    }
    for mode in ["-no-pie", "-static"] {
        let (stdout, ok) = ifunc_word_and_got(&ARM, &["-fuse-ld=lld", mode]);
        assert!(
            ok && stdout == "eq=1\nimpl\nimpl\n",
            "ld.lld {mode}: LLD 23 gives the GOT slot and the data word naming a canonical IFUNC the same \
             .iplt address; bald's program printed {stdout:?} (exit ok: {ok})"
        );
    }
}

/// GNU ld 2.44 does not make an IFUNC canonical when only GOT loads
/// (`R_X86_64_REX_GOTPCRELX`) and 64-bit data words reference it: in a static
/// executable both the `.got` slot and the `.data` word get an
/// `R_X86_64_IRELATIVE` record and hold the implementation, so the program
/// prints `eq=1`. The GOT slot holds the resolver's answer while the data word
/// holds the `.iplt` stub, so `p != tab[0]` and the program prints `eq=0`.
#[test]
fn x86_64_gnu_static_ifunc_data_word_matches_its_got_slot() {
    if !X86_64.usable() {
        return;
    }
    let (stdout, ok) = ifunc_word_and_got(&X86_64, &["-static", "-no-pie"]);
    assert!(
        ok && stdout == "eq=1\nimpl\nimpl\n",
        "GNU ld gives the GOT slot and the data word of a non-canonical IFUNC in a static program the same \
         IRELATIVE value; bald's program printed {stdout:?} (exit ok: {ok})"
    );
}

/// With `-mcpu=power10` the code's `&ifn` is an `R_PPC64_GOT_PCREL34` GOT load
/// and the table holds an `R_PPC64_ADDR64 ifn` word. A function has one
/// address: GNU ld (and bald's GNU personality) give both the resolver's
/// answer, and LLD 23 gives both the canonical PLT entry (`R_PPC64_RELATIVE` to
/// it in the GOT and in the word). The TOC-based (`-mcpu=power9`) GOT load and
/// non-PIE outputs agree; only the PC-relative GOT form misses the IFUNC word
/// rule.
#[test]
fn ppc64le_lld_pie_pcrel_got_load_of_ifunc_matches_its_data_word() {
    const PPC64LE: Target =
        Target { gcc: "powerpc64le-linux-gnu-gcc", qemu: Some(("qemu-ppc64le-static", "/usr/powerpc64le-linux-gnu")) };
    if !PPC64LE.usable() {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let bin = bald_dir(dir.path());
    std::fs::write(
        dir.path().join("defs.c"),
        "static long impl(void) { return 42; }\n\
         static void *res(void) { return (void *)impl; }\n\
         long ifn(void) __attribute__((ifunc(\"res\")));\n",
    )
    .expect("write defs.c");
    std::fs::write(
        dir.path().join("main.c"),
        "#include <stdio.h>\n\
         extern long ifn(void);\n\
         long (*tab[])(void) = { ifn };\n\
         int main(void) {\n\
           long (*volatile p)(void) = ifn;\n\
           printf(\"eq=%d\\n\", p == tab[0]);\n\
           return 0;\n\
         }\n",
    )
    .expect("write main.c");
    run_ok(
        PPC64LE.gcc(dir.path(), &bin).args([
            "-O1",
            "-mcpu=power10",
            "-fPIE",
            "-pie",
            "-fuse-ld=lld",
            "defs.c",
            "main.c",
            "-o",
            "prog",
        ]),
        "link",
    );
    let out = Command::new("qemu-ppc64le-static")
        .args(["-cpu", "power10", "-L"])
        .arg(sysroot_path("/usr/powerpc64le-linux-gnu"))
        .arg("./prog")
        .current_dir(dir.path())
        .output()
        .expect("run program");
    let (stdout, ok) = (String::from_utf8_lossy(&out.stdout).into_owned(), out.status.success());
    assert!(
        ok && stdout == "eq=1\n",
        "an IFUNC's GOT_PCREL34 GOT slot and its data word must hold one address (GNU ld: both the \
         resolver result; LLD 23: both the PLT entry); bald's program printed {stdout:?} (exit ok: {ok})"
    );
}

/// The bitcode defines (prevailing, `plx`) the linkonce_odr helpers
/// `std::char_traits<char>::length` and `basic_string::_M_construct<const
/// char*>`; libstdc++.a's `string-inst.o` defines the same COMDAT groups. LLD
/// 23 extracts 32 libstdc++ members, keeps the LTO object's groups and the
/// program returns `s.size()`, 1. The string is left uninitialised: the program
/// exits with 24 (`-static`) or crashes (`-static-libstdc++`).
#[test]
fn aarch64_lld_static_lto_keeps_linkonce_helpers_shared_with_libstdcxx_archive() {
    if !tools(&["clang++", "qemu-aarch64-static", "aarch64-linux-gnu-g++"]) {
        return;
    }
    let sysroot = sysroot_path("/usr/aarch64-linux-gnu");
    if !sysroot.join("lib").exists() {
        eprintln!("skipping: no aarch64 sysroot");
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let bin = bald_dir(dir.path());
    std::fs::write(
        dir.path().join("main.cc"),
        "#include <string>\nint main() { std::string s(\"x\"); return (int)s.size(); }\n",
    )
    .expect("write main.cc");
    for mode in ["-static", "-static-libstdc++"] {
        run_ok(
            Command::new("clang++")
                .current_dir(dir.path())
                .env("BALD_CACHE", "0")
                .args(["--target=aarch64-linux-gnu", "-fuse-ld=lld"])
                .arg(format!("--ld-path={}", bin.join("ld.lld").display()))
                .args(["-O0", "-flto", mode, "main.cc", "-o", "prog"]),
            "link",
        );
        let out = Command::new("qemu-aarch64-static")
            .arg("-L")
            .arg(&sysroot)
            .arg("./prog")
            .current_dir(dir.path())
            .output()
            .expect("run program");
        assert_eq!(
            out.status.code(),
            Some(1),
            "{mode}: LLD 23 keeps the LTO object's char_traits<char>::length and _M_construct, so \
             std::string(\"x\").size() is 1; bald's program exited with {:?}",
            out.status
        );
    }
}
