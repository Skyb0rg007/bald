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

/// Target description: compiler with its flags, and the runner prefix.
struct Target {
    gcc: &'static str,
    cflags: &'static [&'static str],
    qemu: Option<(&'static str, &'static str)>,
}

impl Target {
    fn usable(&self) -> bool {
        if !tools(&[self.gcc]) {
            return false;
        }
        match self.qemu {
            Some((qemu, sysroot)) => {
                if !tools(&[qemu]) || !sysroot_path(sysroot).join("lib").exists() {
                    eprintln!("skipping: no {qemu} sysroot");
                    return false;
                }
                true
            }
            None => true,
        }
    }

    /// `gcc` with bald as the linker (through `-B`).
    fn gcc(&self, dir: &Path, bin: &Path) -> Command {
        let mut command = Command::new(self.gcc);
        command.current_dir(dir).env("BALD_CACHE", "0").args(self.cflags).arg(format!("-B{}/", bin.display()));
        command
    }

    fn run(&self, dir: &Path, exe: &str) -> String {
        let out = match self.qemu {
            Some((qemu, sysroot)) => run_ok(
                Command::new(qemu).current_dir(dir).arg("-L").arg(sysroot_path(sysroot)).arg(format!("./{exe}")),
                qemu,
            ),
            None if self.cflags.contains(&"-m32") && std::env::var_os("BALD_TEST_I386_RUNNER").is_some() => run_ok(
                Command::new(std::env::var_os("BALD_TEST_I386_RUNNER").unwrap())
                    .arg(format!("./{exe}"))
                    .current_dir(dir),
                exe,
            ),
            None => run_ok(Command::new(format!("./{exe}")).current_dir(dir), exe),
        };
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}

const I386: Target = Target { gcc: "gcc", cflags: &["-m32"], qemu: None };
const ARM: Target =
    Target { gcc: "arm-linux-gnueabihf-gcc", cflags: &[], qemu: Some(("qemu-arm-static", "/usr/arm-linux-gnueabihf")) };
const X86_64: Target = Target { gcc: "gcc", cflags: &[], qemu: None };
const RISCV64: Target =
    Target { gcc: "riscv64-linux-gnu-gcc", cflags: &[], qemu: Some(("qemu-riscv64", "/usr/riscv64-linux-gnu")) };

/// A `-Bsymbolic-functions` library defining an exported IFUNC `f`, a data
/// word naming it, a GOT load of it and (with `call`) a call to it; the PIE
/// program defines its own `f`, which interposes wherever the library's
/// reference stays preemptible. Returns the program's output.
fn bsymbolic_functions_ifunc(target: &Target, call: bool) -> String {
    let dir = tempfile::tempdir().expect("temp dir");
    let bin = bald_dir(dir.path());
    std::fs::write(
        dir.path().join("lib.c"),
        format!(
            "static int two(void) {{ return 2; }}\n\
             static int (*res(unsigned long hwcap))(void) {{ return two; }}\n\
             int f(void) __attribute__((ifunc(\"res\")));\n\
             int (*lib_tab[])(void) = {{ f }};\n\
             int (*lib_code(void))(void) {{ return f; }}\n\
             int lib_call(void) {{ return {}; }}\n",
            if call { "f()" } else { "0" }
        ),
    )
    .expect("write lib.c");
    std::fs::write(
        dir.path().join("main.c"),
        "#include <stdio.h>\n\
         int f(void) { return 7; }\n\
         extern int (*lib_tab[])(void);\nint (*lib_code(void))(void);\nint lib_call(void);\n\
         int main(void) { printf(\"call=%d tab=%d code=%d\\n\", lib_call(), lib_tab[0](), lib_code()()); return 0; }\n",
    )
    .expect("write main.c");
    run_ok(
        target.gcc(dir.path(), &bin).args([
            "-O2",
            "-fPIC",
            "-shared",
            "-Wl,-Bsymbolic-functions",
            "lib.c",
            "-o",
            "libf.so",
        ]),
        "link library",
    );
    run_ok(
        target.gcc(dir.path(), &bin).args([
            "-O2",
            "-fPIE",
            "-pie",
            "main.c",
            "./libf.so",
            "-Wl,-rpath,.",
            "-o",
            "prog",
        ]),
        "link program",
    );
    target.run(dir.path(), "prog")
}

/// GNU ld 2.44's i386 and RISC-V backends, like its x86-64 one, keep a
/// shared library's *data word* naming its own exported IFUNC symbolic under
/// `-Bsymbolic-functions` (`R_386_32 f`, `R_RISCV_64 f`), while its GOT slot
/// binds locally (`IRELATIVE`): the program's definition of `f` interposes
/// on `lib_tab[0]` and the program prints `call=0 tab=7 code=2`.
#[test]
fn i386_gnu_bsymbolic_functions_data_word_naming_ifunc_stays_symbolic() {
    if !I386.usable() {
        return;
    }
    let libc = Command::new("gcc").args(["-m32", "-print-file-name=libc.so.6"]).output().expect("find i386 libc");
    let libc = String::from_utf8_lossy(&libc.stdout);
    if !Path::new(libc.trim()).exists() {
        eprintln!("skipping: no i386 multilib");
        return;
    }
    assert_eq!(
        bsymbolic_functions_ifunc(&I386, false),
        "call=0 tab=7 code=2\n",
        "GNU ld keeps an i386 data word naming an exported IFUNC symbolic under -Bsymbolic-functions \
         (R_386_32, so the program's f interposes); bald writes R_386_IRELATIVE"
    );
}

/// GNU keeps the RISC-V data word interposable while its GOT uses the local resolver.
#[test]
fn riscv64_gnu_bsymbolic_functions_data_word_and_got_keep_distinct_bindings() {
    if !RISCV64.usable() {
        return;
    }
    assert_eq!(bsymbolic_functions_ifunc(&RISCV64, false), "call=0 tab=7 code=2\n");
}

/// arm-linux-gnueabihf-ld (2.42) treats an `STT_GNU_IFUNC` as a function
/// for `-Bsymbolic-functions` even when the library calls it: the call goes
/// through the library's own `.iplt` slot (`R_ARM_IRELATIVE`), and the data
/// word and GOT slot are `R_ARM_IRELATIVE` too, so a program that defines
/// its own `f` does not interpose on any of them (`call=2 tab=2 code=2`).
#[test]
fn arm_gnu_bsymbolic_functions_binds_called_ifunc_locally() {
    if !ARM.usable() {
        return;
    }
    assert_eq!(
        bsymbolic_functions_ifunc(&ARM, true),
        "call=2 tab=2 code=2\n",
        "GNU ld's ARM backend binds a called IFUNC locally under -Bsymbolic-functions; bald leaves it \
         preemptible so the program's definition interposes"
    );
}

/// Links `lib.c` (with `flags`) into an ARM shared library whose
/// `lib_check()` compares its own data word naming an IFUNC with
/// `dlsym(RTLD_DEFAULT, "f")`, and returns what the program prints.
fn arm_library_word_vs_dlsym(lib: &str, flags: &[&str], map: Option<&str>) -> String {
    let dir = tempfile::tempdir().expect("temp dir");
    let bin = bald_dir(dir.path());
    std::fs::write(dir.path().join("lib.c"), lib).expect("write lib.c");
    std::fs::write(
        dir.path().join("main.c"),
        "#include <stdio.h>\nint lib_check(void);\nint main(void) { printf(\"%d\\n\", lib_check()); return 0; }\n",
    )
    .expect("write main.c");
    let mut link = ARM.gcc(dir.path(), &bin);
    link.args(["-O2", "-fPIC", "-shared"]).args(flags);
    if let Some(map) = map {
        std::fs::write(dir.path().join("lib.map"), map).expect("write lib.map");
        link.arg("-Wl,--version-script=lib.map");
    }
    run_ok(link.args(["lib.c", "-ldl", "-o", "libf.so"]), "link library");
    run_ok(
        ARM.gcc(dir.path(), &bin).args(["-O2", "main.c", "./libf.so", "-Wl,-rpath,.", "-ldl", "-o", "prog"]),
        "link program",
    );
    ARM.run(dir.path(), "prog")
}

/// arm-linux-gnueabihf-ld (2.42) exports `f` as `STT_GNU_IFUNC` at its
/// resolver and writes a data word naming the IFUNC as `R_ARM_IRELATIVE`, so
/// the library's own `lib_tab[0] == dlsym(RTLD_DEFAULT, "f")` (prints `1`;
/// ppc64le and s390x `ld` 2.42 do the same). x86-64, AArch64 and RISC-V
/// agree with GNU ld.
#[test]
fn arm_gnu_exported_local_ifunc_data_word_matches_its_export() {
    if !ARM.usable() {
        return;
    }
    let protected = arm_library_word_vs_dlsym(
        "#define _GNU_SOURCE\n#include <dlfcn.h>\n\
         static int two(void) { return 2; }\n\
         static int (*res(unsigned long hwcap))(void) { return two; }\n\
         __attribute__((visibility(\"protected\"))) int f(void) __attribute__((ifunc(\"res\")));\n\
         int (*lib_tab[])(void) = { f };\n\
         int lib_check(void) { return lib_tab[0] == (int (*)(void))dlsym(RTLD_DEFAULT, \"f\"); }\n",
        &["-Wl,-Bsymbolic-functions"],
        None,
    );
    let versioned = arm_library_word_vs_dlsym(
        "#define _GNU_SOURCE\n#include <dlfcn.h>\n\
         static int two(void) { return 2; }\n\
         static int (*res(unsigned long hwcap))(void) { return two; }\n\
         int f_impl(void) __attribute__((ifunc(\"res\"), symver(\"f@@V1\")));\n\
         int (*lib_tab[])(void) = { f_impl };\n\
         int lib_check(void) { return lib_tab[0] == (int (*)(void))dlsym(RTLD_DEFAULT, \"f\"); }\n",
        &[],
        Some("V1 { global: f; lib_check; local: *; };\n"),
    );
    assert_eq!(
        (protected.as_str(), versioned.as_str()),
        ("1\n", "1\n"),
        "GNU ld writes R_ARM_IRELATIVE for a library's data word naming an IFUNC it binds itself but \
         exports at its resolver; bald points the word at the .iplt stub (protected under \
         -Bsymbolic-functions, then symver alias)"
    );
}

/// The program for the two x86-64 tests: an exported (`-rdynamic`) IFUNC
/// defined in a `-fPIC` but non-PIE executable, whose address the program
/// loads from its GOT and also looks up with `dlsym`.
fn x86_64_pic_executable_ifunc(lld: bool) -> String {
    let dir = tempfile::tempdir().expect("temp dir");
    let bin = bald_dir(dir.path());
    std::fs::write(
        dir.path().join("main.c"),
        "#define _GNU_SOURCE\n#include <stdio.h>\n#include <dlfcn.h>\n\
         static int one(void) { return 1; }\n\
         static int (*res(void))(void) { return one; }\n\
         int f(void) __attribute__((ifunc(\"res\")));\n\
         int main(void) {\n\
           int (*volatile p)(void) = f;\n\
           void *d = dlsym(RTLD_DEFAULT, \"f\");\n\
           printf(\"%d %d\\n\", p(), p == (int (*)(void))d);\n\
           return 0;\n\
         }\n",
    )
    .expect("write main.c");
    let mut link = X86_64.gcc(dir.path(), &bin);
    if lld {
        link.arg("-fuse-ld=lld");
    }
    run_ok(link.args(["-O2", "-fPIC", "-no-pie", "-rdynamic", "main.c", "-ldl", "-o", "prog"]), "link program");
    X86_64.run(dir.path(), "prog")
}

/// The program's only references to its own IFUNC `f` are GOT loads
/// (`R_X86_64_REX_GOTPCRELX`). GNU ld 2.44 fills the GOT slot with
/// `R_X86_64_IRELATIVE` and exports `f` as `STT_GNU_IFUNC` at its resolver,
/// so `dlsym` (and any library's `GLOB_DAT`) yields the same implementation
/// address as the program's own `&f`: `1 1`.
#[test]
fn x86_64_gnu_pic_non_pie_exported_ifunc_keeps_one_address() {
    if !X86_64.usable() {
        return;
    }
    assert_eq!(
        x86_64_pic_executable_ifunc(false),
        "1 1\n",
        "GNU ld exports a GOT-only IFUNC of a non-PIE executable as STT_GNU_IFUNC, matching its IRELATIVE \
         GOT slot; bald exports the .iplt stub, so dlsym disagrees with &f"
    );
}

/// LLD 23 keeps a non-PIE executable's IFUNC that is reached only through
/// the GOT non-canonical: the GOT slot is `R_X86_64_IRELATIVE` and `.dynsym`
/// exports `f` as `STT_GNU_IFUNC` at its resolver, so `dlsym` and `&f` agree
/// (`1 1`).
#[test]
fn x86_64_lld_pic_non_pie_exported_ifunc_got_slot_is_irelative() {
    if !X86_64.usable() {
        return;
    }
    assert_eq!(
        x86_64_pic_executable_ifunc(true),
        "1 1\n",
        "LLD gives a GOT-only IFUNC of a non-PIE executable an IRELATIVE GOT slot, matching its \
         STT_GNU_IFUNC export; bald puts the .iplt stub's address in the slot"
    );
}
