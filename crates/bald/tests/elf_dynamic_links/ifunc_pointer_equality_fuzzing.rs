#![cfg(target_os = "linux")]
//! Round-15 differential fuzzing of IFUNC, canonical PLT and function-pointer
//! equality across x86-64, i386, AArch64, ARM, RISC-V, ppc64le and s390x
//! (qemu), in bald's GNU and ld.lld personalities, against GNU ld and LLD 23.
//! The generator built executables and shared libraries whose functions are
//! GNU `ifunc`s, `target_clones` or plain, referenced by calls, `-fno-plt`
//! GOT loads, code and data address-taking and `.init_array`, and compared
//! the output of every program including which implementation ran and which
//! modules saw the same function address.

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

/// Severity: runtime. Input: compiler-generated (gcc `-O2 -fPIC` library
/// with a GNU `ifunc`, linked with `-Bsymbolic-functions`, Ubuntu's
/// `dpkg-buildflags` default; found by the fuzzer on RISC-V and i386).
///
/// GNU ld 2.44's i386 and RISC-V backends, like its x86-64 one, keep a
/// shared library's *data word* naming its own exported IFUNC symbolic under
/// `-Bsymbolic-functions` (`R_386_32 f`, `R_RISCV_64 f`), while its GOT
/// slot binds locally (`IRELATIVE`): the program's definition of `f`
/// interposes on `lib_tab[0]` and the program prints
/// `call=0 tab=7 code=2`. bald copies that rule only for x86-64
/// (`crates/bald-layout-dyn-scan/src/lib.rs` keeps `GF_INTERPOSABLE` on
/// locally bound IFUNCs only when `opts.arch == Arch::X86_64`); on i386 and
/// RISC-V it writes `R_*_IRELATIVE` for the data word too, so the table
/// calls the library's implementation (`tab=2`), and pointer comparisons
/// between the table and the program's `&f` change.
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

/// Severity: runtime. Input: compiler-generated (gcc `-O2 -fPIC` armhf
/// library with a GNU `ifunc` that it also calls, linked with
/// `-Bsymbolic-functions`; found by the fuzzer).
///
/// arm-linux-gnueabihf-ld (2.42) treats an `STT_GNU_IFUNC` as a function
/// for `-Bsymbolic-functions` even when the library calls it: the call goes
/// through the library's own `.iplt` slot (`R_ARM_IRELATIVE`), and the data
/// word and GOT slot are `R_ARM_IRELATIVE` too, so a program that defines
/// its own `f` does not interpose on any of them (`call=2 tab=2 code=2`).
/// bald's GNU personality makes any IFUNC with a PLT call preemptible
/// (`BindingPolicy::preemptible_export_general` returns true for
/// `STT_GNU_IFUNC` with `has_plt`, a rule GNU ld's x86 and RISC-V backends
/// follow), so on ARM the library's call, table and GOT all bind to the
/// program's `f` (`call=7 tab=7 code=7`).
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

/// Severity: runtime. Input: compiler-generated (gcc `-O2 -fPIC` armhf
/// libraries with a GNU `ifunc` that the library binds itself but exports:
/// a protected one under Ubuntu's default `-Bsymbolic-functions`, and one
/// exported through a `symver("f@@V1")` alias while its own name is local
/// in the version script, the usual compat-symbol layout; found by the
/// fuzzer).
///
/// arm-linux-gnueabihf-ld (2.42) exports `f` as `STT_GNU_IFUNC` at its
/// resolver and writes a data word naming the IFUNC as `R_ARM_IRELATIVE`, so
/// the library's own `lib_tab[0] == dlsym(RTLD_DEFAULT, "f")` (prints `1`;
/// ppc64le and s390x `ld` 2.42 do the same). bald's GNU personality also
/// exports the resolver (`crates/bald-output-dyn-symbols/src/lib.rs`,
/// `pic_ifunc`), but on ARM, ppc64le and s390x writes the word as
/// `R_*_RELATIVE` to the `.iplt` stub, as for an IFUNC that is not
/// exported, so the library's table and every lookup of `f` — `dlsym`, or a
/// PIE's `GLOB_DAT` — disagree (prints `0`). x86-64, AArch64 and RISC-V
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

/// Severity: runtime. Input: compiler-generated (gcc `-O2 -fPIC` objects
/// linked `-no-pie -rdynamic`, as when PIC static libraries go into a
/// position-dependent program that exports symbols for its plugins; found
/// by the fuzzer).
///
/// The program's only references to its own IFUNC `f` are GOT loads
/// (`R_X86_64_REX_GOTPCRELX`). GNU ld 2.44 fills the GOT slot with
/// `R_X86_64_IRELATIVE` and exports `f` as `STT_GNU_IFUNC` at its
/// resolver, so `dlsym` (and any library's `GLOB_DAT`) yields the same
/// implementation address as the program's own `&f`: `1 1`. bald's GNU
/// personality also writes `IRELATIVE` into the GOT, but exports `f` as a
/// plain `FUNC` at its `.iplt` stub
/// (`crates/bald-output-dyn-symbols/src/lib.rs`, `pic_ifunc` is false for a
/// non-PIC x86-64 output even though no canonical entry was made), so other
/// modules see a different address: `1 0`.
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

/// Severity: runtime. Input: compiler-generated (same program as
/// `x86_64_gnu_pic_non_pie_exported_ifunc_keeps_one_address`, linked by
/// clang/gcc with `-fuse-ld=lld`; found by the fuzzer).
///
/// LLD 23 keeps a non-PIE executable's IFUNC that is reached only through
/// the GOT non-canonical: the GOT slot is `R_X86_64_IRELATIVE` and `.dynsym`
/// exports `f` as `STT_GNU_IFUNC` at its resolver, so `dlsym` and `&f`
/// agree (`1 1`). bald's ld.lld personality exports the same IFUNC symbol
/// but fills the program's GOT slot statically with the `.iplt` stub's
/// address (no relocation), so the program's `&f` is the stub while every
/// other module gets the resolved implementation: `1 0`.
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
