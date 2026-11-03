#![cfg(target_os = "linux")]
//! Round-8 differential testing with generated multi-file C/C++ programs:
//! gcc driving GNU ld 2.44 against gcc driving bald (GNU personality), and
//! clang driving LLD 23 against clang driving bald (ld.lld personality).
//! Each test is a reduction of a generated program whose output or link
//! result diverged from the reference linker.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn output(command: &mut Command) -> Output {
    command.env("BALD_CACHE", "0").output().expect("spawn")
}

fn ok(command: &mut Command, what: &str) -> String {
    let out = output(command);
    assert!(
        out.status.success(),
        "{what} failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A directory holding a symlink to bald under the personality name `name`,
/// for `gcc -B<dir>/` (`ld`).
fn bald_dir(t: &TestDir, name: &str) -> PathBuf {
    let dir = t.path("bald-bin");
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).expect("symlink bald");
    }
    dir
}

fn write(t: &TestDir, name: &str, text: &str) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, text).unwrap();
    path
}

fn compile(compiler: &str, flags: &[&str], source: &Path, object: &Path) {
    ok(Command::new(compiler).args(flags).arg("-c").arg(source).arg("-o").arg(object), compiler);
}

/// Severity: rejection. Input: compiler-generated.
///
/// A generated program defined `__thread int t10
/// __attribute__((tls_model("local-dynamic"))) = 46;` in an executable TU
/// and was linked with `-Wl,--export-dynamic`. At `-O2` gcc 13 emits the
/// local-dynamic sequence `leaq tv@tlsld(%rip),%rdi; call __tls_get_addr`
/// plus `R_X86_64_DTPOFF32 tv` against the global symbol. In an executable
/// a defined symbol is never preemptible, exported or not, so GNU ld 2.44
/// relaxes LD to LE and the program prints 93 (LLD 23 and bald's ld.lld
/// personality do too; without `--export-dynamic`, or with `-O0`'s GD
/// sequence, bald links it). bald's GNU personality on x86-64 treats the
/// exported definition as imported and refuses the link: "TLS access form
/// R_X86_64_TLSLD against imported `tv` is not supported (only GD/IE for
/// imported thread-locals)". The same happens with `-rdynamic` and with a
/// `--dynamic-list` naming the variable, for PIE and non-PIE executables
/// (i386, AArch64 and RISC-V GNU links succeed).
#[test]
fn gnu_x86_64_exported_local_dynamic_tls_in_executable_links() {
    if !have("gcc") {
        eprintln!("skipping: gcc missing");
        return;
    }
    let t = TestDir::new();
    let src = write(
        &t,
        "tls.c",
        "int printf(const char *, ...);\n\
         __thread int tv __attribute__((tls_model(\"local-dynamic\"))) = 46;\n\
         int main(void) { int a = tv++; printf(\"%d\\n\", a + tv); return 0; }\n",
    );
    let obj = t.path("tls.o");
    compile("gcc", &["-O2", "-fPIE"], &src, &obj);
    let dir = bald_dir(&t, "ld");
    let mut bad = Vec::new();
    for (mode, export) in [("-pie", "-rdynamic"), ("-no-pie", "-Wl,--export-dynamic")] {
        let exe = t.path("prog");
        let link = output(
            Command::new("gcc")
                .arg(format!("-B{}/", dir.display()))
                .arg(mode)
                .arg(&obj)
                .arg(export)
                .arg("-o")
                .arg(&exe),
        );
        if !link.status.success() {
            bad.push(format!("{mode} {export}: link refused: {}", String::from_utf8_lossy(&link.stderr)));
            continue;
        }
        let run = ok(&mut Command::new(&exe), "run");
        if run.trim() != "93" {
            bad.push(format!("{mode} {export}: printed {run:?}, want 93"));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// Severity: rejection. Input: compiler-generated.
///
/// A generated program built for AArch64 with `-mcmodel=tiny -fPIE` loads
/// the address of an IFUNC defined in another TU through the GOT with a
/// literal load, `ldr x0, :got:ifn` (`R_AARCH64_GOT_LD_PREL19`, the tiny
/// model's form of `adrp`+`ldr :got_lo12:`). In a PIE (or static PIE) the
/// GOT slot of an IFUNC holds the resolved address via
/// `R_AARCH64_IRELATIVE`; GNU ld 2.44 and LLD 23 link it and the program
/// prints 43. bald refuses the link in both its GNU and ld.lld
/// personalities with "error[malformed-input]: a GOT relocation in a
/// non-allocated section, which has no GOT entry" (the relocation is in
/// `.text`), whether the IFUNC is in the same TU or another. The same IFUNC
/// reached through `R_AARCH64_ADR_GOT_PAGE` / `LD64_GOT_LO12_NC` (default
/// code model), the same LD_PREL19 against an ordinary function, shared
/// libraries and fixed-address `-fPIC` executables all link.
#[test]
fn aarch64_tiny_model_got_literal_load_of_ifunc_in_pie_links() {
    let gcc = "aarch64-linux-gnu-gcc";
    let qemu = "qemu-aarch64-static";
    if !have(gcc)
        || !Path::new("/usr/aarch64-linux-gnu").is_dir()
        || Command::new(qemu).arg("--version").output().is_err()
    {
        eprintln!("skipping: {gcc}, its sysroot or {qemu} missing");
        return;
    }
    let t = TestDir::new();
    let main = write(
        &t,
        "main.c",
        "int printf(const char *, ...);\n\
         static int impl(int x) { return x + 42; }\n\
         static void *resolve(void) { return (void *)impl; }\n\
         int ifn(int) __attribute__((ifunc(\"resolve\")));\n\
         int call_b(int);\n\
         int main(void) { printf(\"%d\\n\", call_b(1)); return 0; }\n",
    );
    let user = write(&t, "user.c", "int ifn(int);\nint call_b(int x) { int (*volatile p)(int) = ifn; return p(x); }\n");
    let main_o = t.path("main.o");
    let user_o = t.path("user.o");
    compile(gcc, &["-O2", "-fPIE"], &main, &main_o);
    compile(gcc, &["-O2", "-fPIE", "-mcmodel=tiny"], &user, &user_o);
    let gnu = bald_dir(&t, "ld");
    bald_dir(&t, "ld.lld");
    let mut bad = Vec::new();
    for (personality, extra) in [("ld", None), ("ld.lld", Some("-fuse-ld=lld"))] {
        let exe = t.path(&format!("prog-{personality}"));
        let link = output(
            Command::new(gcc)
                .arg(format!("-B{}/", gnu.display()))
                .args(extra)
                .arg("-pie")
                .arg(&main_o)
                .arg(&user_o)
                .arg("-o")
                .arg(&exe),
        );
        if !link.status.success() {
            bad.push(format!("{personality}: link refused: {}", String::from_utf8_lossy(&link.stderr)));
            continue;
        }
        let run = ok(Command::new(qemu).args(["-L", "/usr/aarch64-linux-gnu"]).arg(&exe), "qemu");
        if run.trim() != "43" {
            bad.push(format!("{personality}: printed {run:?}, want 43"));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}
