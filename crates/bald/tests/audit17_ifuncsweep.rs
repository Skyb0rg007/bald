#![cfg(target_os = "linux")]
//! Round-17 sweep of the IFUNC binding repair (53461258b) across x86-64,
//! i386, AArch64, ARM, RISC-V, ppc64le and s390x (qemu), in bald's GNU and
//! ld.lld personalities, against GNU ld and LLD 23: the round-15 IFUNC
//! fuzzer re-run with more `-Bsymbolic*`, `-fPIC -no-pie` and `-rdynamic`
//! cases, plus per-arch probes of exported local IFUNCs, data words, GOT
//! slots and static/static-pie `IRELATIVE`.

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

    /// `gcc` with bald as the linker (through `-B`).
    fn gcc(&self, dir: &Path, bin: &Path) -> Command {
        let mut command = Command::new(self.gcc);
        command.current_dir(dir).env("BALD_CACHE", "0").arg(format!("-B{}/", bin.display()));
        command
    }

    /// Runs `exe`, returning its stdout followed by its stderr (the loader's
    /// diagnostics), and whether it exited successfully.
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
const PPC64LE: Target =
    Target { gcc: "powerpc64le-linux-gnu-gcc", qemu: Some(("qemu-ppc64le-static", "/usr/powerpc64le-linux-gnu")) };

/// Links `lib.c` (`-O2 -fPIC -shared` plus `flags`) into `libf.so` with
/// bald's GNU personality, and a ppc64le program `main.c` against it;
/// returns what the program prints.
fn ppc64le_library_program(lib: &str, main: &str, flags: &[&str], map: Option<&str>) -> (String, bool) {
    let dir = tempfile::tempdir().expect("temp dir");
    let bin = bald_dir(dir.path());
    std::fs::write(dir.path().join("lib.c"), lib).expect("write lib.c");
    std::fs::write(dir.path().join("main.c"), main).expect("write main.c");
    let mut link = PPC64LE.gcc(dir.path(), &bin);
    link.args(["-O2", "-fPIC", "-shared"]).args(flags);
    if let Some(map) = map {
        std::fs::write(dir.path().join("lib.map"), map).expect("write lib.map");
        link.arg("-Wl,--version-script=lib.map");
    }
    run_ok(link.args(["lib.c", "-ldl", "-o", "libf.so"]), "link library");
    run_ok(
        PPC64LE.gcc(dir.path(), &bin).args(["-O2", "main.c", "./libf.so", "-Wl,-rpath,.", "-ldl", "-o", "prog"]),
        "link program",
    );
    PPC64LE.run(dir.path(), "prog")
}

/// An ARM PIE whose local IFUNC `f` is named by a data word and also loaded
/// from the GOT; prints `f() p() (p == f)`.
fn arm_pie_ifunc_word_and_got(lld: bool) -> (String, bool) {
    let dir = tempfile::tempdir().expect("temp dir");
    let bin = bald_dir(dir.path());
    std::fs::write(
        dir.path().join("main.c"),
        "#include <stdio.h>\n\
         static int impl(void) { return 42; }\n\
         static int (*res(void))(void) { return impl; }\n\
         int f(void) __attribute__((ifunc(\"res\")));\n\
         int (*volatile p)(void) = f;\n\
         int main(void) { printf(\"%d %d %d\\n\", f(), p(), p == f); return 0; }\n",
    )
    .expect("write main.c");
    let mut link = ARM.gcc(dir.path(), &bin);
    if lld {
        link.arg("-fuse-ld=lld");
    }
    run_ok(link.args(["-O2", "-fPIE", "-pie", "main.c", "-o", "prog"]), "link program");
    ARM.run(dir.path(), "prog")
}

/// Severity: runtime. Input: compiler-generated (armhf gcc `-O2 -fPIE -pie`,
/// Ubuntu's default, of a program with a GNU `ifunc` that it keeps in a
/// function-pointer variable and compares with `&f`; found by the IFUNC
/// fuzzer re-run, ARM seeds 30005/30019/40022/..., reduced).
///
/// The data word `p = f` is `R_ARM_ABS32 f` and the comparison's `&f` is an
/// `R_ARM_GOT_BREL` GOT load. arm-linux-gnueabihf-ld (2.42) and LLD 23 both
/// fill the word and the GOT slot with `R_ARM_IRELATIVE`, so both hold the
/// implementation and the program prints `42 42 1`. Since 53461258b bald
/// (both personalities) writes the data word as `R_ARM_IRELATIVE`
/// (`crates/bald-output-dyn-relocs/src/lib.rs`, `bald-reloc`
/// `base_relative_site` now include ARM) but still fills the GOT slot with
/// `R_ARM_RELATIVE` to the `.iplt` stub (`bald_layout_ifunc_aliases::
/// resolver_got` leaves ARM out of both its GNU and LLD rules), so `p != &f`
/// and the program prints `42 42 0`. Before the repair both held the stub
/// and compared equal. The same split shows in an ARM shared library with
/// a hidden IFUNC (word vs GOT) and in a `-Bsymbolic` library whose exported
/// IFUNC (now exported at its resolver) is compared with its own GOT load.
#[test]
fn arm_pie_ifunc_data_word_and_got_slot_hold_the_same_address() {
    if !ARM.usable() {
        return;
    }
    for lld in [false, true] {
        let (stdout, ok) = arm_pie_ifunc_word_and_got(lld);
        assert!(
            ok && stdout == "42 42 1\n",
            "{}: GNU ld and LLD give the data word and the GOT slot of a local IFUNC the same \
             R_ARM_IRELATIVE value; bald's program printed {stdout:?} (exit ok: {ok})",
            if lld { "ld.lld" } else { "GNU ld" }
        );
    }
}

/// Severity: runtime. Input: compiler-generated (gcc `-O2` x86-64
/// non-PIE program, `-fno-pic -no-pie` or `-fPIC -no-pie`, that calls its
/// own GNU `ifunc`, linked against a `-fPIC` library holding a pointer to
/// it, as a plugin callback table does; found by the IFUNC fuzzer re-run,
/// x86-64 seed 30100, reduced).
///
/// The program only calls `f` (`R_X86_64_PLT32`), and the library's
/// `lib_ptr = f` makes the program export it. GNU ld 2.44 exports a
/// non-PIE program's IFUNC that has a PLT entry as a plain `FUNC` at that
/// canonical PLT entry, so the library's `R_X86_64_64 f` needs no resolver
/// call and the program prints `1 1`. Since 53461258b bald's GNU
/// personality exports every x86-64 IFUNC without a direct address
/// reference (`dynamic.iplt.direct`) as `STT_GNU_IFUNC` at its resolver
/// (`crates/bald-output-dyn-symbols/src/lib.rs`, `pic_ifunc`), a rule GNU
/// applies only to GOT-only IFUNCs; ld.so relocates the library first and
/// refuses to start the program: "IFUNC symbol 'f' referenced in
/// 'libl.so' is defined in the executable and creates an unsatisfiable
/// circular dependency". (LLD itself makes the same choice, so the ld.lld
/// personality is not affected.)
#[test]
fn x86_64_gnu_non_pie_called_ifunc_is_exported_at_its_plt_entry() {
    if !X86_64.usable() {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let bin = bald_dir(dir.path());
    std::fs::write(
        dir.path().join("l.c"),
        "extern int f(void);\n\
         int (*const lib_ptr)(void) = f;\n\
         int lib_call(void) { return 10 * lib_ptr(); }\n",
    )
    .expect("write l.c");
    std::fs::write(
        dir.path().join("main.c"),
        "#include <stdio.h>\n\
         static int impl(void) { return 1; }\n\
         static int (*res(void))(void) { return impl; }\n\
         int f(void) __attribute__((ifunc(\"res\")));\n\
         int lib_call(void);\n\
         int main(void) { printf(\"%d %d\\n\", f(), lib_call() / 10); return 0; }\n",
    )
    .expect("write main.c");
    run_ok(X86_64.gcc(dir.path(), &bin).args(["-O2", "-fPIC", "-shared", "l.c", "-o", "libl.so"]), "link library");
    run_ok(
        X86_64.gcc(dir.path(), &bin).args(["-O2", "-fno-pic", "-no-pie", "main.c", "./libl.so", "-o", "prog"]),
        "link program",
    );
    let (stdout, ok) = X86_64.run(dir.path(), "prog");
    assert!(
        ok && stdout == "1 1\n",
        "GNU ld exports a called IFUNC of a non-PIE program as FUNC at its PLT entry, so the library's \
         pointer to it loads; bald's program printed {stdout:?} (exit ok: {ok})"
    );
}

/// Severity: runtime. Input: compiler-generated (gcc `-O2 -fPIC` ppc64le
/// libraries with a GNU `ifunc` that the library binds itself but exports:
/// a protected one under Ubuntu's default `-Bsymbolic-functions`, and one
/// exported through a `symver("f@@V1")` alias while its own name is local
/// in the version script; the ppc64le half of
/// `audit15_ifuncfuzz::arm_gnu_exported_local_ifunc_data_word_matches_its_export`,
/// found again by the round-17 fuzzer re-run, seed 30056).
///
/// powerpc64le-linux-gnu-ld (2.42) exports `f` as `STT_GNU_IFUNC` at its
/// resolver and writes the library's data word naming it as
/// `R_PPC64_IRELATIVE`, so `lib_tab[0] == dlsym(RTLD_DEFAULT, "f")`
/// (prints `1`). 53461258b taught bald this rule for ARM (s390x already
/// matched), but on ppc64le (ELFv2) bald still exports the resolver while
/// writing the word as `R_PPC64_RELATIVE` to the IFUNC's call stub
/// (`bald-reloc` `base_relative_site` and `bald-output-dyn-relocs`
/// list only `Arch::Ppc64V1` among the PowerPC ABIs), so the library's
/// table and every lookup of `f` disagree (prints `0`).
#[test]
fn ppc64le_gnu_exported_local_ifunc_data_word_matches_its_export() {
    if !PPC64LE.usable() {
        return;
    }
    let main =
        "#include <stdio.h>\nint lib_check(void);\nint main(void) { printf(\"%d\\n\", lib_check()); return 0; }\n";
    let protected = ppc64le_library_program(
        "#define _GNU_SOURCE\n#include <dlfcn.h>\n\
         static int two(void) { return 2; }\n\
         static int (*res(void))(void) { return two; }\n\
         __attribute__((visibility(\"protected\"))) int f(void) __attribute__((ifunc(\"res\")));\n\
         int (*lib_tab[])(void) = { f };\n\
         int lib_check(void) { return lib_tab[0] == (int (*)(void))dlsym(RTLD_DEFAULT, \"f\"); }\n",
        main,
        &["-Wl,-Bsymbolic-functions"],
        None,
    );
    let versioned = ppc64le_library_program(
        "#define _GNU_SOURCE\n#include <dlfcn.h>\n\
         static int two(void) { return 2; }\n\
         static int (*res(void))(void) { return two; }\n\
         int f_impl(void) __attribute__((ifunc(\"res\"), symver(\"f@@V1\")));\n\
         int (*lib_tab[])(void) = { f_impl };\n\
         int lib_check(void) { return lib_tab[0] == (int (*)(void))dlsym(RTLD_DEFAULT, \"f\"); }\n",
        main,
        &[],
        Some("V1 { global: f; lib_check; local: *; };\n"),
    );
    assert_eq!(
        (protected, versioned),
        (("1\n".to_string(), true), ("1\n".to_string(), true)),
        "GNU ld writes R_PPC64_IRELATIVE for a library's data word naming an IFUNC it binds itself but \
         exports at its resolver; bald points the word at the IFUNC call stub (protected under \
         -Bsymbolic-functions, then symver alias)"
    );
}

/// Severity: runtime. Input: compiler-generated (gcc `-O2 -fPIC` ppc64le
/// library linked with Ubuntu's default `-Wl,-Bsymbolic-functions`,
/// defining a GNU `ifunc` that it calls, keeps in a table and loads from
/// its GOT, used by a program that defines its own `f`; found by the
/// round-17 fuzzer re-run, ppc64le seeds 30112 and 30252, reduced).
///
/// powerpc64le-linux-gnu-ld (2.42) keeps the library's *call* preemptible
/// (`R_PPC64_JMP_SLOT f`, so the program's `f` runs: `call=7`) but binds
/// its address references locally under `-Bsymbolic-functions`: the table
/// word and the GOT slot are `R_PPC64_IRELATIVE`, giving `tab=2 code=2`.
/// bald's GNU personality makes an IFUNC preemptible for every reference
/// once the library calls it (`ifunc_binding::local_ifuncs` in
/// `crates/bald-layout-dyn-scan` drops any symbol with a PLT call from the
/// locally bound set; 53461258b exempted only ARM, whose GNU backend binds
/// the call locally too), so the word and GOT slot become
/// `R_PPC64_ADDR64 f` and the program's `f` is used everywhere
/// (`call=7 tab=7 code=7`). Without the call bald already matches (`tab=2
/// code=2`).
#[test]
fn ppc64le_gnu_bsymbolic_functions_keeps_called_ifunc_address_local() {
    if !PPC64LE.usable() {
        return;
    }
    let out = ppc64le_library_program(
        "static int impl(void) { return 2; }\n\
         static int (*res(void))(void) { return impl; }\n\
         int f(void) __attribute__((ifunc(\"res\")));\n\
         int (*lib_tab[])(void) = { f };\n\
         int lib_call(void) { return f(); }\n\
         int lib_code(void) { int (*volatile p)(void) = f; return p(); }\n",
        "#include <stdio.h>\n\
         int f(void) { return 7; }\n\
         int lib_call(void);\nint lib_code(void);\nextern int (*lib_tab[])(void);\n\
         int main(void) { printf(\"call=%d tab=%d code=%d\\n\", lib_call(), lib_tab[0](), lib_code()); return 0; }\n",
        &["-Wl,-Bsymbolic-functions"],
        None,
    );
    assert_eq!(
        out,
        ("call=7 tab=2 code=2\n".to_string(), true),
        "GNU ld's ppc64 backend binds a -Bsymbolic-functions library's table word and GOT slot for its \
         own called IFUNC locally (IRELATIVE); bald lets the program's f interpose on them"
    );
}

/// Severity: wrong-output. Input: real-script:GNU ld
/// `powerpc64le-linux-gnu-ld --verbose -pie -z now` (unmodified) with a C
/// program that calls a local IFUNC (glibc-style resolver); found by the
/// round-16 script fuzzer re-run with IFUNC mutations, seed 172728, then
/// reproduced on the unmodified script.
///
/// On PowerPC64 GNU ld's `.iplt` is the array of IFUNC addresses that ld.so
/// fills (`R_PPC64_IRELATIVE`) and the call stubs load; the default `-z now`
/// script places `.iplt : { *(.iplt) }` with `.plt` inside PT_GNU_RELRO, so
/// the slot is read-only once relocation is done. The repair of
/// `audit16_scriptfuzz::ppc64_iplt_statement_in_the_default_data_segment_gets_no_code`
/// moved bald's stub code to `.text.iplt`, but bald keeps the address slots
/// in a linker-made `.igot` section that no statement of GNU's script
/// claims: it becomes an orphan placed after `.data`, outside RELRO, and
/// the resolved IFUNC pointer every call jumps through stays writable for
/// the program's lifetime (without `-T`, bald's own layout keeps `.igot`
/// inside RELRO). The program still prints `42`.
#[test]
fn ppc64le_gnu_ifunc_slot_stays_in_relro_under_the_default_now_script() {
    if !PPC64LE.usable() || !tools(&["powerpc64le-linux-gnu-ld", "readelf"]) {
        return;
    }
    let verbose = Command::new("powerpc64le-linux-gnu-ld").args(["--verbose", "-pie", "-z", "now"]).output();
    let Ok(verbose) = verbose else {
        eprintln!("skipping: powerpc64le-linux-gnu-ld --verbose failed");
        return;
    };
    let text = String::from_utf8_lossy(&verbose.stdout);
    let mut parts = text.split("==================================================");
    let Some(script) = parts.nth(1) else {
        eprintln!("skipping: no default script in --verbose output");
        return;
    };
    let dir = tempfile::tempdir().expect("temp dir");
    let bin = bald_dir(dir.path());
    std::fs::write(dir.path().join("pie-now.ld"), script).expect("write script");
    std::fs::write(
        dir.path().join("main.c"),
        "#include <stdio.h>\n\
         static int impl(void) { return 42; }\n\
         static int (*res(void))(void) { return impl; }\n\
         int f(void) __attribute__((ifunc(\"res\")));\n\
         int main(void) { printf(\"%d\\n\", f()); return 0; }\n",
    )
    .expect("write main.c");
    run_ok(
        PPC64LE.gcc(dir.path(), &bin).args([
            "-O2",
            "-fPIE",
            "-pie",
            "-Wl,-z,now",
            "-Wl,-T,pie-now.ld",
            "main.c",
            "-o",
            "prog",
        ]),
        "link program",
    );
    assert_eq!(PPC64LE.run(dir.path(), "prog"), ("42\n".to_string(), true));
    let headers = run_ok(Command::new("readelf").args(["-Wl", "prog"]).current_dir(dir.path()), "readelf -l");
    let headers = String::from_utf8_lossy(&headers.stdout);
    let relro = headers
        .lines()
        .find_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.first() == Some(&"GNU_RELRO")).then(|| {
                let start = u64::from_str_radix(fields[2].trim_start_matches("0x"), 16).expect("relro vaddr");
                let size = u64::from_str_radix(fields[5].trim_start_matches("0x"), 16).expect("relro memsz");
                (start, start + size)
            })
        })
        .expect("PT_GNU_RELRO");
    let relocs = run_ok(Command::new("readelf").args(["-Wr", "prog"]).current_dir(dir.path()), "readelf -r");
    let slots: Vec<u64> = String::from_utf8_lossy(&relocs.stdout)
        .lines()
        .filter(|line| line.contains("R_PPC64_IRELATIVE"))
        .map(|line| u64::from_str_radix(line.split_whitespace().next().expect("offset"), 16).expect("offset"))
        .collect();
    assert!(!slots.is_empty(), "the program has an IRELATIVE slot");
    let outside: Vec<String> =
        slots.iter().filter(|&&slot| slot < relro.0 || slot >= relro.1).map(|slot| format!("{slot:#x}")).collect();
    assert!(
        outside.is_empty(),
        "GNU ld's -z now script keeps the IFUNC address slot (.iplt) inside PT_GNU_RELRO \
         [{:#x}, {:#x}); bald's R_PPC64_IRELATIVE slots {outside:?} lie outside it",
        relro.0,
        relro.1
    );
}
