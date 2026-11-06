#![cfg(target_os = "linux")]
//! Round-16 linker-script fuzzing of hosted dynamic programs on the
//! architectures round 14 did not cover (riscv64, ppc64le, s390x, armhf,
//! i386): each reference linker's own `ld --verbose` scripts (`-pie`,
//! `-pie -z now`, `-shared`, non-PIE) mutated the way projects edit them,
//! linked by the cross gcc drivers through bald's GNU personality and run
//! under qemu with the distribution sysroots. Expected behaviour is GNU ld's.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use std::path::PathBuf;
use std::process::Command;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// A directory holding bald as `ld`, for `<triple>-gcc -B` (GNU personality).
fn driver_dir(t: &TestDir) -> PathBuf {
    let dir = t.path("bald-bin");
    if !dir.exists() {
        std::fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink(bald_executable(), dir.join("ld")).expect("symlink bald");
    }
    dir
}

/// GNU ld's own `-pie -z now` script for ppc64le (`elf64lppc`), as
/// `powerpc64le-linux-gnu-ld --verbose -pie -z now` prints it: in this
/// variant `.plt` and `.iplt` sit with `.got` inside the RELRO region,
/// because on PowerPC64 both are arrays of function addresses (`NOBITS`,
/// written by ld.so), not code.
fn ppc64le_default_pie_now_script() -> Option<String> {
    let out = Command::new("powerpc64le-linux-gnu-ld").args(["--verbose", "-pie", "-z", "now"]).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let mut parts = text.split("==================================================");
    let script = parts.nth(1)?.to_owned();
    (script.contains(".iplt") && script.contains("DATA_SEGMENT_RELRO_END")).then_some(script)
}

/// Severity: runtime. Input: real-script:GNU ld `powerpc64le-linux-gnu-ld
/// --verbose -pie -z now` (unmodified) with a C program that
/// calls a local IFUNC (glibc-style resolver, `__attribute__((ifunc))`).
///
/// On PowerPC64 GNU ld's `.iplt` is the IFUNC counterpart of `.plt`: a
/// `NOBITS`, `SHF_WRITE` array of resolved addresses that the default
/// scripts place in the data segment (inside RELRO for `-z now`, after
/// `.got` otherwise); the call stubs live in `.text` (`*(.sfpr .glink)`).
/// bald names its IFUNC call stubs `.iplt` and gives the section
/// `SHF_ALLOC|SHF_EXECINSTR` code (x86's meaning of the name), so the
/// script's `.iplt : { *(.iplt) }` statement drops executable stubs into
/// the data segment: the RW PT_LOAD becomes `RWE`, and with `-z now` the
/// stubs sit inside PT_GNU_RELRO, which ld.so remaps read-only (no exec)
/// before `main` — the first call to the IFUNC faults (SIGSEGV under
/// qemu-ppc64le; GNU's output prints `42`). Without the `-z now` variant the
/// program runs but every PIE/executable with an IFUNC has a writable and
/// executable data segment. Found by the round-16 script fuzzer on the
/// unmodified default `-pie -z now` script (every ppc64le `main` with an
/// IFUNC crashed).
#[test]
fn ppc64_iplt_statement_in_the_default_data_segment_gets_no_code() {
    let gcc = "powerpc64le-linux-gnu-gcc";
    let script = ppc64le_default_pie_now_script();
    let Some(script) = script.filter(|_| have(gcc) && have("readelf")) else {
        eprintln!("skipping: needs {gcc}, powerpc64le-linux-gnu-ld and readelf");
        return;
    };
    let t = TestDir::new();
    std::fs::write(t.path("pie-now.ld"), script).unwrap();
    std::fs::write(
        t.path("ifunc.c"),
        "#include <stdio.h>\n\
         static int impl(int x) { return x * 3; }\n\
         static void *pick(void) { return (void *)impl; }\n\
         int triple(int) __attribute__((ifunc(\"pick\")));\n\
         int main(void) { printf(\"%d\\n\", triple(14)); return 0; }\n",
    )
    .unwrap();
    let out = Command::new(gcc)
        .env("BALD_CACHE", "0")
        .current_dir(t.path(""))
        .arg(format!("-B{}/", driver_dir(&t).display()))
        .args(["-O1", "ifunc.c", "-Wl,-z,now", "-Wl,-T,pie-now.ld", "-o", "prog"])
        .output()
        .expect("run gcc");
    assert!(out.status.success(), "link: {}", String::from_utf8_lossy(&out.stderr));

    let headers = Command::new("readelf").args(["-lW"]).arg(t.path("prog")).output().expect("readelf");
    let headers = String::from_utf8_lossy(&headers.stdout).into_owned();
    let wx_loads: Vec<&str> =
        headers.lines().filter(|l| l.trim_start().starts_with("LOAD") && l.contains(" RWE ")).collect();
    assert!(
        wx_loads.is_empty(),
        "no PT_LOAD may be writable and executable (GNU ld: `.iplt` is a NOBITS address array, \
         the RW LOAD stays RW); bald: {wx_loads:?}\n{headers}"
    );

    let qemu = "qemu-ppc64le-static";
    let sysroot = bald_test_support_base::cross::sysroot_path("/usr/powerpc64le-linux-gnu");
    if !have(qemu) || !sysroot.exists() {
        eprintln!("skipping the run: needs {qemu} and {}", sysroot.display());
        return;
    }
    let run = Command::new(qemu).arg("-L").arg(&sysroot).arg(t.path("prog")).output().expect("run qemu");
    assert!(
        run.status.success() && String::from_utf8_lossy(&run.stdout) == "42\n",
        "the IFUNC call must work after RELRO is applied (GNU ld: `42`); got {:?} stdout {:?} stderr {:?}",
        run.status,
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}
