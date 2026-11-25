#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::compiler_archiver;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have(tools: &[&str]) -> bool {
    for tool in tools {
        if Command::new(tool).arg("--version").output().is_err() {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    true
}

/// GCC's LTO plugin, which `gcc -flto` hands to the linker.
fn have_gcc_lto() -> bool {
    let output = Command::new("gcc").arg("-print-prog-name=liblto_plugin.so").output();
    let found = output.is_ok_and(|output| {
        let path = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        Path::new(&path).is_file()
            || Command::new("gcc")
                .arg("-print-file-name=liblto_plugin.so")
                .output()
                .is_ok_and(|o| Path::new(String::from_utf8_lossy(&o.stdout).trim()).is_file())
    });
    if !found {
        eprintln!("skipping: GCC LTO plugin missing");
    }
    found
}

fn ok(command: &mut Command, what: &str) -> Output {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{what} failed: {}", String::from_utf8_lossy(&output.stderr));
    output
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit14-gnuresolve-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("bin")).unwrap();
    std::os::unix::fs::symlink(bald_executable(), dir.join("bin/ld")).unwrap();
    // clang -fuse-ld=bfd looks for ld.bfd.
    std::os::unix::fs::symlink(bald_executable(), dir.join("bin/ld.bfd")).unwrap();
    dir
}

fn cc(dir: &Path, stem: &str, flags: &[&str], source: &str) {
    std::fs::write(dir.join(format!("{stem}.c")), source).unwrap();
    ok(
        Command::new("gcc")
            .args(["-O1", "-fPIC"])
            .args(flags)
            .args(["-c", &format!("{stem}.c"), "-o", &format!("{stem}.o")])
            .current_dir(dir),
        "gcc -c",
    );
}

fn archive(dir: &Path, archive: &str, members: &[&str]) {
    let members: Vec<String> = members.iter().map(|member| format!("{member}.o")).collect();
    ok(Command::new("ar").arg("rcs").arg(archive).args(&members).current_dir(dir), "ar");
}

/// Link `args` with `gcc -flto` driving bald's GNU personality and run the
/// program.
fn link_and_run(dir: &Path, args: &[&str]) -> String {
    let bin = format!("-B{}", dir.join("bin").display());
    let link = Command::new("gcc")
        .arg(&bin)
        .arg("-flto")
        .args(args)
        .args(["-o", "prog"])
        .env("BALD_CACHE", "0")
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(link.status.success(), "bald link failed: {}", String::from_utf8_lossy(&link.stderr));
    let run = Command::new(dir.join("prog")).env("LD_LIBRARY_PATH", dir).output().unwrap();
    assert!(run.status.success(), "program failed: {}", String::from_utf8_lossy(&run.stderr));
    String::from_utf8_lossy(&run.stdout).into_owned()
}

/// GNU ld extracts an archive member for a name a `--defsym` (or script
/// assignment) reads only while that name is undefined; a weak definition
/// read before the archive (`d.o`'s `hook`) makes it defined, so with
/// `--defsym=alias_hook=hook main.o d.o libm.a` (as `LDFLAGS` put it before
/// the objects) nothing is extracted and the program prints `default` (GNU
/// ld 2.44, with or without `-flto`).
#[test]
fn defsym_read_of_a_weakly_defined_name_extracts_no_member() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let dir = scratch("defsym-weak");
    cc(
        &dir,
        "main",
        &[],
        "#include <stdio.h>\nextern __attribute__((weak)) const char *hook(void);\n\
         int main(void) { puts(hook ? hook() : \"none\"); return 0; }\n",
    );
    cc(&dir, "d", &[], "__attribute__((weak)) const char *hook(void) { return \"default\"; }\n");
    cc(&dir, "m", &[], "const char *hook(void) { return \"member\"; }\n");
    archive(&dir, "libm.a", &["m"]);
    let bin = format!("-B{}", dir.join("bin").display());
    let link = Command::new("gcc")
        .arg(&bin)
        .args(["-Wl,--defsym=alias_hook=hook", "main.o", "d.o", "libm.a", "-o", "prog"])
        .env("BALD_CACHE", "0")
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(link.status.success(), "bald link failed: {}", String::from_utf8_lossy(&link.stderr));
    let run = ok(&mut Command::new(dir.join("prog")), "program");
    let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(stdout, "default\n", "GNU ld 2.44 keeps the earlier weak definition and extracts nothing");
}

/// GNU ld walks an archive's map in order and extracts the first member
/// defining a still-undefined name, weak definitions included. For `main.o
/// liba.a` with `liba.a = [w.o s.o]`, where the IR `main.o` reads `t0`, the
/// native `w.o` defines `t0` weakly, has a constructor and references `v0`,
/// and the IR `s.o` defines `v0` and a strong `t0`, GNU ld 2.44 extracts
/// `w.o` for `t0`, then `s.o` for `v0`; `s.o`'s strong `t0` wins and `w.o`'s
/// constructor runs (`ctor w`, `t0=195`). With a native `main.o` or a native
/// `s.o` bald agrees with GNU ld. Seed 547 shows the same with a native
/// member holding a common `v0` and an IR object after the archive defining
/// `v0`: GNU ld extracts the member (its constructor runs), bald does not.
#[test]
fn lto_reference_extracts_the_first_weak_member_before_a_strong_ir_member() {
    if !have(&["gcc", "ar"]) || !have_gcc_lto() {
        return;
    }
    let dir = scratch("weak-member-first");
    cc(
        &dir,
        "main",
        &["-flto"],
        "#include <stdio.h>\nextern int t0;\n\
         int main(void) { printf(\"t0=%d\\n\", t0); return 0; }\n",
    );
    cc(
        &dir,
        "w",
        &[],
        "#include <stdio.h>\n__attribute__((weak)) int t0 = 194;\nextern int v0;\n\
         long use_v0(void) { return v0; }\n\
         __attribute__((constructor)) static void ctor(void) { puts(\"ctor w\"); }\n",
    );
    cc(&dir, "s", &["-flto"], "int v0 = 195;\nint t0 = 195;\n");
    archive(&dir, "liba.a", &["w", "s"]);
    let stdout = link_and_run(&dir, &["main.o", "liba.a"]);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(stdout, "ctor w\nt0=195\n", "GNU ld 2.44 extracts the weak member first");
}

/// GNU ld scans an archive after the first plugin-claimed file again once
/// the plugin has added its objects, but only for names still undefined
/// then. With `o0.o libw.a main.o liba.a` (IR `o0.o` calls `m_a00`, which
/// IR `liba.a(a00.o)` defines and which reads `v0`; native `main.o`
/// defines `v0`; native `libw.a(w.o)` defines `v0` weakly and has a
/// constructor), `v0` is defined by `main.o` when the rescan happens, so
/// GNU ld 2.44 never extracts `w.o` (prints `41`). With either `o0.o` or
/// `a00.o` native bald agrees with GNU ld.
#[test]
fn post_plugin_rescan_does_not_extract_for_a_name_a_later_object_defines() {
    if !have(&["gcc", "ar"]) || !have_gcc_lto() {
        return;
    }
    let dir = scratch("rescan-defined");
    cc(
        &dir,
        "main",
        &[],
        "#include <stdio.h>\nint v0 = 1;\nlong m_o0(void);\n\
         int main(void) { printf(\"%ld\\n\", m_o0()); return 0; }\n",
    );
    cc(&dir, "o0", &["-flto"], "long m_a00(void);\nlong m_o0(void) { return m_a00(); }\n");
    cc(&dir, "a00", &["-flto"], "extern int v0;\nlong m_a00(void) { return v0 + 40; }\n");
    cc(
        &dir,
        "w",
        &[],
        "#include <stdio.h>\n__attribute__((weak)) int v0 = 2;\n\
         __attribute__((constructor)) static void ctor(void) { puts(\"ctor w\"); }\n",
    );
    archive(&dir, "libw.a", &["w"]);
    archive(&dir, "liba.a", &["a00"]);
    let stdout = link_and_run(&dir, &["o0.o", "libw.a", "main.o", "liba.a"]);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(stdout, "41\n", "GNU ld 2.44 finds v0 defined on its rescan");
}

/// GNU ld scans an archive that follows the last object before a plugin-claimed
/// member again once the plugin has added its objects, and a name a `--defsym`
/// reads is undefined then if nothing defined it. With `main.o lib.a
/// --defsym=f1=f2`, where `main.o` reads `v1`, `lib.a` is `[a00.o a01.o]`, the IR
/// `a00.o` defines `v1` and the native `a01.o` defines `f2` (and has a
/// constructor), GNU ld 2.44 extracts `a01.o` on that rescan and links (`ctor a01`,
/// `1`); with a native `a00.o` it reports `f2` undefined, as bald does. Seed 270
/// hit the same refusal with the `--defsym` before the objects and a weak reference
/// to `f2` in `main.o`. The same rescan is missing for an ordinary reference (seed
/// 719): `gcc -flto -shared lib.o libf.a user.o`, with an IR `lib.o`, the native
/// `user.o` calling `f2` and `libf.a(a01.o)` defining it, GNU ld 2.44 extracts
/// `a01.o` (`f2` defined in `.dynsym`, its constructor runs when the library
/// loads); bald leaves `f2` an undefined import, so loading the library fails.
#[test]
fn post_plugin_rescan_extracts_for_names_read_after_the_archive() {
    if !have(&["gcc", "ar"]) || !have_gcc_lto() {
        return;
    }
    let dir = scratch("defsym-rescan");
    cc(&dir, "main", &[], "#include <stdio.h>\nextern int v1;\nint main(void) { printf(\"%d\\n\", v1); return 0; }\n");
    cc(&dir, "a00", &["-flto"], "int v1 = 1;\n");
    cc(
        &dir,
        "a01",
        &[],
        "#include <stdio.h>\nint f2(void) { return 2; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor a01\"); }\n",
    );
    archive(&dir, "lib.a", &["a00", "a01"]);
    let stdout = link_and_run(&dir, &["main.o", "lib.a", "-Wl,--defsym=f1=f2"]);
    // Seed 719: an ordinary object reference read after the archive, in a
    // shared library (where the undefined symbol is no link error).
    cc(&dir, "lib", &["-flto"], "int lib_entry(void) { return 0; }\n");
    cc(&dir, "user", &[], "int f2(void);\nint use_f2(void) { return f2(); }\n");
    archive(&dir, "libf.a", &["a01"]);
    let bin = format!("-B{}", dir.join("bin").display());
    ok(
        Command::new("gcc")
            .arg(&bin)
            .args(["-flto", "-shared", "lib.o", "libf.a", "user.o", "-o", "libu.so"])
            .env("BALD_CACHE", "0")
            .current_dir(&dir),
        "bald -shared link",
    );
    let nm = ok(Command::new("nm").args(["-D", "--defined-only", "libu.so"]).current_dir(&dir), "nm");
    let defines_f2 = String::from_utf8_lossy(&nm.stdout).lines().any(|line| line.ends_with(" f2"));
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(stdout, "ctor a01\n1\n", "GNU ld 2.44 extracts a01.o for the --defsym read");
    assert!(defines_f2, "GNU ld 2.44 extracts libf.a(a01.o) for user.o's f2 on the rescan");
}

#[test]
fn lenient_backward_extraction_ignores_references_lto_removes() {
    if !have(&["gcc", "ar"]) || !have_gcc_lto() {
        return;
    }
    let dir = scratch("dead-backref");
    cc(
        &dir,
        "main",
        &[],
        "#include <stdio.h>\nint v0 = 421;\nint main(void) { printf(\"v0=%d\\n\", v0); return 0; }\n",
    );
    cc(&dir, "o0", &["-flto"], "long m_a11(void);\nlong m_o0(void) { return m_a11(); }\n");
    cc(&dir, "a11", &[], "int v0 = 195;\nlong m_a11(void) { return 1; }\n");
    archive(&dir, "lib.a", &["a11"]);
    let stdout = link_and_run(&dir, &["main.o", "lib.a", "o0.o"]);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(stdout, "v0=421\n", "GNU ld 2.44 extracts nothing: no reference survives LTO");
}

/// GNU ld inserts the plugin's objects after the last plain object file
/// before the archive whose member it claimed first, ahead of the members
/// already extracted from archives in between. With `main.o l1.a l2.a`,
/// where `main.o` calls `m_a01` in the native `l1.a(a01.o)`, which calls
/// `f1` in the IR `l2.a(a03.o)`, GNU ld 2.44's `.init_array` is `crtbegin,
/// ltrans.o, a01.o` (the map file shows it), so the IR member's
/// constructor runs first (`ctor ir`, `ctor native`). The same holds with
/// both members in one archive, and with `main.o x.o l1.a l2.a` (GNU ld:
/// `x`, `ir`, `native`); with `main.o l1.a x.o l2.a` both linkers put the
/// LTO output after `x.o`.
#[test]
fn lto_objects_for_an_archive_member_follow_the_last_object_before_its_archive() {
    if !have(&["gcc", "ar"]) || !have_gcc_lto() {
        return;
    }
    let dir = scratch("lto-position");
    cc(
        &dir,
        "main",
        &[],
        "#include <stdio.h>\nlong m_a01(void);\n\
         int main(void) { printf(\"%ld\\n\", m_a01()); return 0; }\n",
    );
    cc(
        &dir,
        "a01",
        &[],
        "#include <stdio.h>\nint f1(void);\nlong m_a01(void) { return f1(); }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor native\"); }\n",
    );
    cc(
        &dir,
        "a03",
        &["-flto"],
        "#include <stdio.h>\nint f1(void) { return 7; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor ir\"); }\n",
    );
    archive(&dir, "l1.a", &["a01"]);
    archive(&dir, "l2.a", &["a03"]);
    let stdout = link_and_run(&dir, &["main.o", "l1.a", "l2.a"]);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(stdout, "ctor ir\nctor native\n7\n", "GNU ld 2.44 places the LTO output after main.o");
}

/// GNU ld extracts a plugin-claimed archive member for a name that is
/// currently common when the member's IR defines it weakly or as a common
/// (the plugin symbol table holds no "is this a real definition" bit): with
/// `main.o lib.a`, `main.o` holding `int v1;` as a common and the bitcode
/// `lib.a(a.o)` holding `__attribute__((weak)) int v1 = 193;` (or a common
/// `v1`) and a constructor, GNU ld 2.44 with LLVMgold extracts `a.o` and its
/// constructor runs (`ctor a00`, then `0`). A native member, or a strong
/// bitcode definition, behaves the same in both linkers.
#[test]
fn bitcode_weak_member_extracts_for_a_common_in_gnu_mode() {
    let llvm_gold = Path::new("/usr/lib/llvm-18/lib/LLVMgold.so").exists()
        || Command::new("llvm-config").arg("--libdir").output().is_ok_and(|output| {
            output.status.success()
                && Path::new(String::from_utf8_lossy(&output.stdout).trim()).join("LLVMgold.so").is_file()
        });
    if !have(&["clang", "ar"]) || !llvm_gold {
        eprintln!("skipping: needs clang with LLVMgold");
        return;
    }
    let dir = scratch("bitcode-common");
    let clang = |stem: &str, flags: &[&str], source: &str| {
        std::fs::write(dir.join(format!("{stem}.c")), source).unwrap();
        ok(
            Command::new("clang")
                .arg("-O1")
                .args(flags)
                .args(["-c", &format!("{stem}.c"), "-o", &format!("{stem}.o")])
                .current_dir(&dir),
            "clang -c",
        );
    };
    clang(
        "main",
        &[],
        "#include <stdio.h>\n__attribute__((common)) int v1;\n\
         int main(void) { printf(\"%d\\n\", v1); return 0; }\n",
    );
    clang(
        "a",
        &["-flto"],
        "#include <stdio.h>\n__attribute__((weak)) int v1 = 193;\n\
         __attribute__((constructor)) static void k(void) { puts(\"ctor a00\"); }\n",
    );
    ok(Command::new(compiler_archiver("clang")).args(["rcs", "lib.a", "a.o"]).current_dir(&dir), "LLVM archive");
    let bin = format!("-B{}", dir.join("bin").display());
    let link = Command::new("clang")
        .args(["-fuse-ld=bfd", &bin, "-flto", "main.o", "lib.a", "-o", "prog"])
        .env("BALD_CACHE", "0")
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(link.status.success(), "bald link failed: {}", String::from_utf8_lossy(&link.stderr));
    let run = ok(&mut Command::new(dir.join("prog")), "program");
    let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(stdout, "ctor a00\n0\n", "GNU ld 2.44 with LLVMgold extracts the bitcode member");
}
