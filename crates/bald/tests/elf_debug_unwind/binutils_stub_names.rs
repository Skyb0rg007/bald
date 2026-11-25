#![cfg(target_os = "linux")]
//! Round-6 audit of bald against the tools that inspect linker output
//! (objdump, gdb, symbolizers, packaging scanners). Expected values are the
//! reference linkers' (GNU ld, LLD 23), hard-coded.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use std::path::{Path, PathBuf};
use std::process::Command;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn have_all(tools: &[&str]) -> bool {
    let ok = tools.iter().all(|t| have(t));
    if !ok {
        eprintln!("skipping: one of {tools:?} is missing");
    }
    ok
}

fn run_ok(cmd: &mut Command, what: &str) {
    let out = cmd.env("BALD_CACHE", "0").output().unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(
        out.status.success(),
        "{what} failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn write(t: &TestDir, name: &str, text: &str) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, text).unwrap();
    path
}

/// The `brasl` call lines of `s390x-linux-gnu-objdump -d`.
fn s390x_calls(image: &Path) -> Vec<String> {
    let out = Command::new("s390x-linux-gnu-objdump").arg("-d").arg(image).output().expect("run objdump");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| l.contains("brasl"))
        .map(|l| l.split_whitespace().last().unwrap_or_default().to_string())
        .collect()
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// Any s390x program or library calling into a shared library gets a lazy
/// PLT. GNU ld (2.42/2.44 `elf64-s390`) and LLD 23 (SystemZ) both write the
/// ABI's 32-byte PLT0 and 32-byte entries, which binutils' synthetic symbol
/// table (`elf_s390_get_synthetic_symtab`, used by objdump and gdb) indexes
/// by position: entry *i* is `<.rela.plt[i]>@plt`. objdump then labels
/// every call `brasl %r14,... <lib_add@plt>`, and gdb resolves stubs and
/// `break lib_add` before `run` through the same names. bald (both the `ld`
/// and `ld.lld` personalities) writes mold's 48-byte PLT0 with 16-byte
/// entries, so the position-derived names land on the wrong stubs: the call
/// to `lib_add` is shown as `<lib_add@plt+0x10>`, the call to `lib_sub` as
/// `<lib_mul@plt+0x10>`, and the stub named `lib_mul@plt` is really
/// `lib_mul`'s only by coincidence (with more imports the names drift
/// further; in a glibc program `lib_add@plt` sits on `lib_mul`'s stub).
/// A debugger breakpoint on `lib_add@plt` therefore fires on calls to
/// another function, and disassembly/backtraces name the wrong import.
/// (The x86 IBT PLT had the same class of problem, fixed by emitting local
/// `name@plt` symbols; the s390x writer was not covered.)
/// Likely: the s390x PLT writer (bald-output-* s390x PLT/PLT0 encoding) or
/// the `name@plt` symbol gate in crates/bald-layout-assign.
#[test]
fn s390x_plt_stubs_are_named_for_their_own_imports_by_binutils() {
    if !have_all(&["clang", "s390x-linux-gnu-objdump"]) {
        return;
    }
    let t = TestDir::new();
    let lib = write(
        &t,
        "l.c",
        "int lib_add(int a, int b) { return a + b; }\nint lib_mul(int a, int b) { return a * b; }\n\
         int lib_sub(int a, int b) { return a - b; }\n",
    );
    let user = write(
        &t,
        "m.c",
        "int lib_add(int, int);\nint lib_mul(int, int);\nint lib_sub(int, int);\n\
         int run(void) { return lib_add(1, 2) + lib_mul(3, 4) + lib_sub(5, 6); }\n",
    );
    for (src, obj) in [(&lib, "l.o"), (&user, "m.o")] {
        run_ok(
            Command::new("clang")
                .args(["--target=s390x-linux-gnu", "-fPIC", "-O1", "-c"])
                .arg(src)
                .arg("-o")
                .arg(t.path(obj)),
            "clang -c",
        );
    }
    let so = t.path("libl.so");
    run_ok(
        Command::new(bald_executable())
            .args(["-m", "elf64_s390", "-shared", "-soname", "libl.so"])
            .arg(t.path("l.o"))
            .arg("-o")
            .arg(&so),
        "bald -shared libl.so",
    );
    let lld_dir = t.path("lld-bin");
    std::fs::create_dir(&lld_dir).unwrap();
    std::os::unix::fs::symlink(bald_executable(), lld_dir.join("ld.lld")).unwrap();
    let expected = ["<lib_add@plt>", "<lib_mul@plt>", "<lib_sub@plt>"];
    for (personality, program) in [(bald_executable(), "gnu.so"), (lld_dir.join("ld.lld"), "lld.so")] {
        let out = t.path(program);
        let mut cmd = Command::new(&personality);
        if program == "gnu.so" {
            cmd.args(["-m", "elf64_s390"]);
        }
        run_ok(cmd.arg("-shared").arg(t.path("m.o")).arg(&so).arg("-o").arg(&out), "bald -shared user");
        let calls = s390x_calls(&out);
        assert_eq!(
            calls, expected,
            "{program}: objdump names the PLT stubs by position (GNU ld / LLD 23 32-byte entries); \
             bald's calls are labelled {calls:?}"
        );
    }
}
