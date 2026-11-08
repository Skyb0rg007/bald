#![cfg(target_os = "linux")]
//! Round-29 audit of COMMON symbols (GNU personality) against GNU ld 2.44:
//! archive members replacing commons, with GCC LTO IR members in the mix,
//! and (ld.lld personality) against LLD 23's `--fortran-common`.

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn gnu_ld() -> PathBuf {
    PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld")
}

fn ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("{what}: {error}"));
    assert!(out.status.success(), "{what} failed:\n{}", String::from_utf8_lossy(&out.stderr));
    out
}

fn have_gcc_lto(dir: &Path) -> bool {
    let probe = dir.join("probe.c");
    std::fs::write(&probe, "int main(void){return 0;}\n").unwrap();
    let out = Command::new("gcc").args(["-flto", "-c"]).arg(&probe).arg("-o").arg(dir.join("probe.o")).output();
    if !out.is_ok_and(|out| out.status.success()) {
        eprintln!("skipping: gcc -flto unavailable");
        return false;
    }
    true
}

fn cc(dir: &Path, name: &str, flags: &[&str], source: &str) {
    std::fs::write(dir.join(format!("{name}.c")), source).unwrap();
    ok(
        Command::new("gcc")
            .args(["-fcommon", "-O1", "-c"])
            .args(flags)
            .arg(format!("{name}.c"))
            .arg("-o")
            .arg(format!("{name}.o"))
            .current_dir(dir),
        "gcc -c",
    );
}

/// Link with `gcc -B<dir>` (an `ld` symlink to `linker`) and return stdout.
fn link_and_run(dir: &Path, linker: &Path, tag: &str, args: &[&str]) -> String {
    let bin = dir.join(tag);
    std::fs::create_dir_all(&bin).unwrap();
    let ld = bin.join("ld");
    if !ld.exists() {
        std::os::unix::fs::symlink(linker, &ld).unwrap();
    }
    let exe = dir.join(format!("{tag}.out"));
    ok(
        Command::new("gcc")
            .arg(format!("-B{}/", bin.display()))
            .args(args)
            .arg("-o")
            .arg(&exe)
            .current_dir(dir)
            .env("BALD_CACHE", "0"),
        &format!("{tag} link"),
    );
    String::from_utf8_lossy(&ok(&mut Command::new(&exe), &format!("{tag} run")).stdout).into_owned()
}

/// Severity: runtime. Input: compiler-generated (`-fcommon` C: a native
/// object with a tentative `int d0[6];`, and a static library built with
/// `gcc -flto` whose member declares `d0` as well, either tentatively or as
/// a weak initialized definition, next to a function the program tests
/// through a weak reference).
///
/// GNU ld 2.44 (with GCC 13's `liblto_plugin`) extracts a GCC IR archive
/// member whose plugin symbol table defines a name the link only has as a
/// COMMON so far, also when that IR definition is itself a common or weak:
/// `main.o common.o lib.a` loads `lib.a(member.o)`, its constructor runs
/// and the weak `u3` resolves, so the program prints `ctor member` and
/// `0 3` (same with a fat member, an IR `main.o`, an IR `common.o`, and on
/// AArch64/RISC-V; a native member with the same symbols stays lazy, and
/// LLVMgold IR stays lazy too). bald leaves the member lazy and prints
/// `0 -1`. Regression from f482a0afd, which dropped the GNU-mode
/// `PLUGIN_IR_DEFINITION` upgrade and rewrote
/// `gnu_lto_common::gcc_ir_common_and_weak_definitions_extract_for_common`
/// to expect `0 -1` (that test's expectation contradicts GNU ld 2.44 and
/// must be reverted to `0 3` together with this fix).
/// Likely: crates/bald-resolve-lazy-table/src/lib.rs (`build_table`: the
/// `real` flag for GNU-order IR `LazySym::Def` entries).
#[test]
fn gnu_gcc_ir_common_or_weak_member_replaces_a_native_common() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    if !have_gcc_lto(dir) {
        return;
    }
    cc(
        dir,
        "main",
        &[],
        "#include <stdio.h>\nextern int d0[];\nint u3(void) __attribute__((weak));\n\
         int main(void) { printf(\"%d %d\\n\", d0[0], u3 ? u3() : -1); return 0; }\n",
    );
    cc(dir, "common", &[], "int d0[6];\n");
    let members = [("tentative", "int d0[5];"), ("weak", "__attribute__((weak)) int d0[5] = {9};")];
    for (kind, decl) in members {
        let source = format!(
            "#include <stdio.h>\n{decl}\nint u3(void) {{ return 3; }}\n\
             __attribute__((constructor)) static void c(void) {{ puts(\"ctor member\"); }}\n"
        );
        cc(dir, "member", &["-flto"], &source);
        let _ = std::fs::remove_file(dir.join("lib.a"));
        ok(Command::new("ar").args(["rcs", "lib.a", "member.o"]).current_dir(dir), "ar");
        let args = ["-flto", "main.o", "common.o", "lib.a"];
        let expected = "ctor member\n0 3\n";
        if gnu_ld().is_file() {
            let reference = link_and_run(dir, &gnu_ld(), &format!("ref-{kind}"), &args);
            assert_eq!(reference, expected, "GNU ld 2.44 reference changed ({kind})");
        }
        let bald = link_and_run(dir, &bald_executable(), &format!("bald-{kind}"), &args);
        assert_eq!(bald, expected, "the {kind} GCC IR member must replace the native COMMON ({kind})");
    }
}

/// Severity: runtime. Input: compiler-generated (Fortran-style C: the
/// program's tentative `int d0[4];` is a COMMON block whose initialized
/// "BLOCK DATA" definition lives in a static library, next to a shared
/// library built from the same sources that allocates the block itself;
/// linked with `clang -fuse-ld=lld -Wl,--fortran-common prog.o libs.so
/// libblk.a`).
///
/// With `--fortran-common`, LLD 23 extracts an archive member that defines
/// a data symbol the link so far only has as a COMMON from a relocatable
/// object; a shared library's definition read in between does not change
/// that (the object's COMMON still prevails over it). LLD loads
/// `libblk.a(blk.o)`: the program prints `91 5`. bald's ld.lld personality
/// treats the earlier shared definition as settling the name and leaves the
/// member lazy: the BLOCK DATA initializer is lost and the program prints
/// `0 -1`. With the archive before the shared library, or without the
/// shared library, bald agrees; same with an LTO program object and in a
/// `--start-group`.
/// Likely: crates/bald-resolve-extract-shadows/src/lib.rs (`DsoShadows`
/// counting the shared definition against the lld common upgrade) or
/// crates/bald-resolve-lazy-table/src/lib.rs.
#[test]
fn lld_fortran_common_upgrades_a_common_after_a_shared_definition() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let clang = Command::new("clang").arg("--version").output();
    if !clang.is_ok_and(|out| out.status.success()) {
        eprintln!("skipping: clang unavailable");
        return;
    }
    let compile = |name: &str, flags: &[&str], source: &str| {
        std::fs::write(dir.join(format!("{name}.c")), source).unwrap();
        ok(
            Command::new("clang")
                .args(["-fcommon", "-O1"])
                .args(flags)
                .arg(format!("{name}.c"))
                .arg("-o")
                .arg(name)
                .current_dir(dir),
            "clang",
        );
    };
    compile(
        "prog.o",
        &["-c"],
        "#include <stdio.h>\nint d0[4];\nint g(void) __attribute__((weak));\n\
         int main(void) { printf(\"%d %d\\n\", d0[0], g ? g() : -1); return 0; }\n",
    );
    compile("blk.o", &["-c"], "int d0[4] = {91};\nint g(void) { return 5; }\n");
    compile("libs.so", &["-shared", "-fPIC"], "int d0[4];\nint lib_read(void) { return d0[0]; }\n");
    ok(Command::new("ar").args(["rcs", "libblk.a", "blk.o"]).current_dir(dir), "ar");
    let reference = reference_lld_path(Flavor::LdLld);
    let bald_dir = dir.join("bald-bin");
    std::fs::create_dir_all(&bald_dir).unwrap();
    let bald = bald_dir.join("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &bald).unwrap();
    let mut results = Vec::new();
    for (linker, tag) in [(reference, "ref"), (bald, "bald")] {
        ok(
            Command::new("clang")
                .arg("-fuse-ld=lld")
                .arg(format!("--ld-path={}", linker.display()))
                .args(["-Wl,--fortran-common", "prog.o", "libs.so", "libblk.a", "-Wl,-rpath,$ORIGIN", "-o", tag])
                .current_dir(dir)
                .env("BALD_CACHE", "0"),
            &format!("{tag} link"),
        );
        let out = ok(&mut Command::new(dir.join(tag)), &format!("{tag} run"));
        results.push(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    assert_eq!(results[0], "91 5\n", "LLD 23 reference changed");
    assert_eq!(results[1], results[0], "--fortran-common must load libblk.a(blk.o) for the COMMON d0");
}
