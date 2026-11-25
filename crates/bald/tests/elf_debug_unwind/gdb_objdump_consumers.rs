#![cfg(target_os = "linux")]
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

fn driver_dir(t: &TestDir) -> PathBuf {
    let dir = t.path("bald-bin");
    if !dir.exists() {
        std::fs::create_dir(&dir).unwrap();
        for name in ["ld", "ld.lld"] {
            std::os::unix::fs::symlink(bald_executable(), dir.join(name)).expect("symlink bald");
        }
    }
    dir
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

const LIB: &str = "int lib_work(int x) {\n  return x + 1;\n}\nint lib_two(int x) {\n  return x + 2;\n}\n";
const MAIN: &str =
    "int lib_work(int);\nint lib_two(int);\nint main(void) {\n  return lib_work(3) + lib_two(1) - 7;\n}\n";

fn objdump_disassembly(image: &Path) -> String {
    let out = Command::new("objdump").arg("-d").arg(image).output().expect("run objdump");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Ubuntu's gcc (and any gcc given `-fcf-protection`) marks objects IBT, so
/// every x86-64 dynamic executable gets an IBT PLT. GNU ld 2.44 lays it out as
/// `.plt` + `.plt.sec`, which BFD's `get_synthetic_symtab` decodes; gdb turns
/// those synthetic `lib_work@plt` symbols into solib trampolines named
/// `lib_work`, so `gdb -batch -ex 'break lib_work' -ex run ./app` (the usual
/// scripted-debugging / CI pattern, before the library is loaded) answers
/// `Breakpoint 1 at ...` and stops in the library.
#[test]
fn gnu_ibt_plt_lets_gdb_break_on_library_function_before_run() {
    if !have_all(&["gcc", "gdb"]) || !bald_test_support_base::elf_core::elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let bin = format!("-B{}/", driver_dir(&t).display());
    let lib = write(&t, "l.c", LIB);
    let main = write(&t, "m.c", MAIN);
    let so = t.path("libl.so");
    let app = t.path("app");
    run_ok(
        Command::new("gcc")
            .args(["-g", "-O0", "-fPIC", "-shared", "-fcf-protection=full", &bin])
            .arg(&lib)
            .arg("-o")
            .arg(&so),
        "gcc -shared",
    );
    run_ok(
        Command::new("gcc")
            .args(["-g", "-O0", "-fcf-protection=full", "-Wl,-z,ibt", &bin])
            .arg(&main)
            .arg(&so)
            .arg("-o")
            .arg(&app),
        "gcc link",
    );
    let out =
        Command::new("gdb").args(["-q", "-batch", "-nx", "-ex", "break lib_work"]).arg(&app).output().expect("run gdb");
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(
        text.contains("Breakpoint 1 at"),
        "gdb cannot resolve `break lib_work` through bald's IBT PLT (GNU ld 2.44's \
         .plt.sec stub resolves as a solib trampoline):\n{text}"
    );
}

/// GNU ld 2.44 (`-m elf_i386`) writes `.plt` + `.plt.sec`, so `objdump -d`
/// names the stubs `<lib_work@plt>` and labels every call.
#[test]
fn gnu_i386_ibt_plt_stubs_are_recognised_by_binutils() {
    if !have_all(&["clang", "objdump"]) {
        return;
    }
    let t = TestDir::new();
    let lib = write(&t, "l.c", LIB);
    let main = write(
        &t,
        "m.c",
        "int lib_work(int);\nint lib_two(int);\nvoid _start(void) {\n  lib_work(1);\n  lib_two(2);\n  for (;;) {}\n}\n",
    );
    for (src, obj) in [(&lib, "l.o"), (&main, "m.o")] {
        run_ok(
            Command::new("clang")
                .args(["--target=i686-linux-gnu", "-fcf-protection=full", "-fPIC", "-O1", "-c"])
                .arg(src)
                .arg("-o")
                .arg(t.path(obj)),
            "clang -c",
        );
    }
    let so = t.path("libl.so");
    let app = t.path("app");
    run_ok(
        Command::new(bald_executable())
            .args(["-m", "elf_i386", "-shared", "-z", "ibt", "-soname", "libl.so"])
            .arg(t.path("l.o"))
            .arg("-o")
            .arg(&so),
        "bald -shared",
    );
    run_ok(
        Command::new(bald_executable())
            .args(["-m", "elf_i386", "-pie", "-z", "ibt", "--dynamic-linker", "/lib/ld-linux.so.2"])
            .arg(t.path("m.o"))
            .arg(&so)
            .arg("-o")
            .arg(&app),
        "bald -pie",
    );
    let text = objdump_disassembly(&app);
    for stub in ["<lib_work@plt>:", "<lib_two@plt>:"] {
        assert!(text.contains(stub), "objdump -d finds no {stub} stub (GNU ld 2.44 output has it):\n{text}");
    }
}

/// The ld.lld-personality counterpart: clang with `-fcf-protection=full` (on a
/// distribution whose crt objects are IBT-marked) gives an IBT output, and LLD
/// 23 writes `.plt` + `.plt.sec`, so `objdump -d` names the stubs
/// (`<lib_work@plt>`, `call ... <lib_work@plt>`) and gdb resolves `break
/// lib_work` before `run`.
#[test]
fn lld_ibt_plt_stubs_are_recognised_by_binutils() {
    if !have_all(&["clang", "objdump"]) || !bald_test_support_base::elf_core::elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let ld_path = format!("--ld-path={}", driver_dir(&t).join("ld.lld").display());
    let lib = write(&t, "l.c", LIB);
    let main = write(&t, "m.c", MAIN);
    let so = t.path("libl.so");
    let app = t.path("app");
    run_ok(
        Command::new("clang")
            .args(["-O0", "-fPIC", "-shared", "-fcf-protection=full", "-fuse-ld=lld", &ld_path])
            .arg(&lib)
            .arg("-o")
            .arg(&so),
        "clang -shared",
    );
    run_ok(
        Command::new("clang")
            .args(["-O0", "-fcf-protection=full", "-fuse-ld=lld", "-Wl,-z,force-ibt", &ld_path])
            .arg(&main)
            .arg(&so)
            .arg("-o")
            .arg(&app),
        "clang link",
    );
    let text = objdump_disassembly(&app);
    for stub in ["<lib_work@plt>:", "<lib_two@plt>:"] {
        assert!(text.contains(stub), "objdump -d finds no {stub} stub (LLD 23 output has it):\n{text}");
    }
}
