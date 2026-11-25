#![cfg(target_os = "linux")]
//! Round-9 differential testing with generated multi-file C/C++ programs
//! (shared libraries, archives, dlopen plugins, symbol versioning, copy
//! relocations, TLS, IFUNCs, `__start_`/`__stop_` registries) across
//! x86-64, i386, AArch64 and RISC-V, gcc/clang and the GNU/ld.lld
//! personalities. Each test is a reduction of a generated program whose
//! link diverged from GNU ld 2.44 or LLD 23.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_elf::elf_script::system_ld_path;
use std::path::PathBuf;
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

/// Severity: wrong-output. Input: compiler-generated.
///
/// A generated C++ program built with `g++ -flto -O2` divides two
/// `unsigned __int128` values; the libcall `__udivti3` first appears in the
/// LTO ltrans object. g++'s link line is `... -lstdc++ -lm -lgcc_s -lgcc
/// -lc -lgcc_s -lgcc` under Ubuntu's default `--as-needed`, with the same
/// libraries handed to the plugin as `-plugin-opt=-pass-through=`. Nothing
/// needed `libgcc_s.so` before the plugin ran; on the post-LTO rescan of
/// the pass-through libraries GNU ld 2.44 sees `libgcc_s.so.1`'s
/// definition and then takes `__udivti3` from `libgcc.a(_udivdi3.o)`
/// (`-Wl,-y,__udivti3` shows both): the program has a local
/// `t __udivti3`, no `.dynsym` entry for it and no `GCC_3.0` version need.
/// The same happens on AArch64 and RISC-V, for `__popcountdi2` at `-O0`,
/// for `__clzdi2` on RISC-V, for i386 `__udivdi3`, for `g++ -shared -flto`
/// libraries, and with `gcc -shared-libgcc`. bald binds the LTO reference
/// to `libgcc_s.so.1` instead (`U __udivti3@GCC_3.0`, a `libgcc_s.so.1` `GCC_3.0` entry in
/// `.gnu.version_r`), an interposable dynamic import GNU ld never creates.
/// F1492's repair covers gcc's C order (`-lgcc` before `--as-needed
/// -lgcc_s`) but not g++'s, where the unneeded as-needed DSO comes first.
/// GNU also rescans the archives without pass-through options. A preceding
/// `--no-as-needed` library instead remains the helper's provider. Every
/// `g++ -flto` program that needs a libgcc helper is affected.
#[test]
fn gnu_cxx_lto_libcall_prefers_libgcc_archive_over_unneeded_libgcc_s() {
    if !have("g++") {
        eprintln!("skipping: g++ missing");
        return;
    }
    let t = TestDir::new();
    let src = t.path("d.cc");
    std::fs::write(
        &src,
        "#include <cstdio>\n#include <cstdlib>\n\
         int main(int c, char **v) {\n\
           unsigned __int128 a = (unsigned __int128)std::strtoull(v[0], 0, 0) + ((unsigned __int128)c << 70);\n\
           unsigned __int128 b = c + 3;\n\
           std::printf(\"%llu\\n\", (unsigned long long)(a / b));\n\
           return 0;\n\
         }\n",
    )
    .unwrap();
    let obj = t.path("d.o");
    let compiled = output(Command::new("g++").args(["-O2", "-flto", "-c"]).arg(&src).arg("-o").arg(&obj));
    if !compiled.status.success() {
        eprintln!("skipping: g++ -flto unavailable");
        return;
    }
    let dir = bald_dir(&t, "ld");
    let exe = t.path("prog");
    ok(
        Command::new("g++").arg(format!("-B{}/", dir.display())).args(["-O2", "-flto"]).arg(&obj).arg("-o").arg(&exe),
        "bald link",
    );
    let run = ok(&mut Command::new(&exe), "run");
    assert_eq!(run.trim(), "0");
    let dynsym = ok(Command::new("readelf").args(["-W", "--dyn-syms"]).arg(&exe), "readelf");
    let versions = ok(Command::new("readelf").arg("-V").arg(&exe), "readelf -V");
    let imported: Vec<&str> = dynsym.lines().filter(|l| l.contains("__udivti3")).collect();
    assert!(
        imported.is_empty() && !versions.contains("GCC_3.0"),
        "GNU ld links __udivti3 from libgcc.a; bald imports it from libgcc_s.so.1:\n{}\n{versions}",
        imported.join("\n")
    );
    // After code generation, GNU rescans archives without a pass-through
    // list too; a DSO explicitly retained before that still supplies helpers.
    // GNU ld 2.44 is the reference: Ubuntu's 2.42 snapshot still imports the
    // helper from the as-needed libgcc_s.
    let Some(gnu_ld) = system_ld_path() else {
        eprintln!("skipping the reference comparison: no GNU ld");
        return;
    };
    let reference = t.path("reference-bin");
    std::fs::create_dir_all(&reference).unwrap();
    std::os::unix::fs::symlink(gnu_ld, reference.join("ld")).expect("symlink GNU ld");
    for (mode, dynamic) in [("-Wl,--as-needed", false), ("-Wl,--no-as-needed", true)] {
        for (label, driver) in [("reference", &reference), ("bald", &dir)] {
            let mut command = Command::new("g++");
            command.arg(format!("-B{}/", driver.display()));
            let exe = t.path(&format!("{mode}-{label}"));
            ok(
                command
                    .args(["-O2", "-flto", "-nodefaultlibs"])
                    .arg(&obj)
                    .arg(mode)
                    .args(["-lgcc_s", "-lgcc", "-lc"])
                    .arg("-o")
                    .arg(&exe),
                "kept-library link",
            );
            let dynsym = ok(Command::new("readelf").args(["-W", "--dyn-syms"]).arg(&exe), "readelf");
            assert_eq!(
                dynsym.lines().any(|line| line.contains("UND __udivti3@GCC_3.0")),
                dynamic,
                "{mode}/{label}: {dynsym}"
            );
            assert_eq!(ok(&mut Command::new(exe), "run").trim(), "0");
        }
    }
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// A generated AArch64 program (`aarch64-linux-gnu-gcc -O2 -flto
/// -fno-pic -no-pie`) defines `int fn(int) __attribute__((ifunc("res")))`
/// in the executable, takes its address (`int (*dp)(int) = fn;`) and links
/// against a shared library that calls `fn`. GNU ld 2.44 exports `fn` as
/// `STT_GNU_IFUNC` and, as it does for every output with IFUNC or
/// `STB_GNU_UNIQUE` symbols, sets `EI_OSABI` to `ELFOSABI_GNU` (`file`:
/// "GNU/Linux"). bald's LTO path exports the pre-canonicalization symbol:
/// `.dynsym` has `fn` as type 10 at the resolver while `.symtab` has `fn`
/// as `FUNC` at the canonical PLT entry, and the header stays
/// `ELFOSABI_NONE` (SYSV), so the dynamic symbol's type is an undefined
/// OS-specific value (`readelf`: "<OS specific>: 10") and the two symbol
/// tables disagree about `fn`. Without `-flto` bald exports a consistent
/// canonical `FUNC` (and SYSV is then right); x86-64 is unaffected and
/// RISC-V behaves like AArch64.
#[test]
fn gnu_aarch64_lto_exported_ifunc_without_gnu_osabi() {
    let gcc = "aarch64-linux-gnu-gcc";
    if !have(gcc) {
        eprintln!("skipping: {gcc} missing");
        return;
    }
    let t = TestDir::new();
    let lib = t.path("l.c");
    std::fs::write(&lib, "extern int fn(int);\nint lib_call(int x) { return fn(x); }\n").unwrap();
    let main = t.path("m.c");
    std::fs::write(
        &main,
        "int printf(const char *, ...);\n\
         static int fa(int x) { return x + 1; }\n\
         static int (*res(void))(int) { return fa; }\n\
         int fn(int) __attribute__((ifunc(\"res\")));\n\
         int (*dp)(int) = fn;\n\
         int lib_call(int);\n\
         int main(void) { printf(\"%d %d %d\\n\", lib_call(1), dp(2), fn(3)); return 0; }\n",
    )
    .unwrap();
    let dir = bald_dir(&t, "ld");
    let so = t.path("libl.so");
    let b = format!("-B{}/", dir.display());
    ok(Command::new(gcc).arg(&b).args(["-O2", "-fPIC", "-shared"]).arg(&lib).arg("-o").arg(&so), "link lib");
    let exe = t.path("m");
    let probe = output(Command::new(gcc).args(["-O2", "-flto", "-c"]).arg(&main).arg("-o").arg(t.path("probe.o")));
    if !probe.status.success() {
        eprintln!("skipping: {gcc} -flto unavailable");
        return;
    }
    ok(
        Command::new(gcc).arg(&b).args(["-O2", "-flto", "-fno-pic", "-no-pie"]).arg(&main).arg(&so).arg("-o").arg(&exe),
        "link exe",
    );
    let header = ok(Command::new("readelf").arg("-h").arg(&exe), "readelf -h");
    let syms = ok(Command::new("readelf").args(["-W", "-s"]).arg(&exe), "readelf -s");
    let ifuncs: Vec<&str> = syms
        .lines()
        .filter(|l| l.ends_with(" fn") && (l.contains("IFUNC") || l.contains("<OS specific>: 10")))
        .collect();
    assert!(
        ifuncs.is_empty() || header.contains("UNIX - GNU"),
        "STT_GNU_IFUNC symbols in an ELFOSABI_NONE output:\n{}\n{}",
        ifuncs.join("\n"),
        header.lines().find(|l| l.contains("OS/ABI")).unwrap_or("")
    );
}
