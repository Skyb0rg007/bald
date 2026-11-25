#![cfg(target_os = "linux")]
//! Round-9 audit: GNU-mode symbol resolution and archive extraction around
//! `--as-needed` shared libraries, archive groups and repeated archives,
//! where bald differs from GNU ld 2.44.

use bald_test_support_base::bald_executable;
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

fn ok(command: &mut Command, what: &str) -> Output {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{what} failed: {}", String::from_utf8_lossy(&output.stderr));
    output
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit9-groups-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("bin")).unwrap();
    std::os::unix::fs::symlink(bald_executable(), dir.join("bin/ld")).unwrap();
    dir
}

/// Compile `source` with `gcc -fPIC -c` into `dir/<stem>.o`.
fn cc(dir: &Path, stem: &str, source: &str) {
    std::fs::write(dir.join(format!("{stem}.c")), source).unwrap();
    ok(
        Command::new("gcc")
            .args(["-fPIC", "-O1", "-c", &format!("{stem}.c"), "-o", &format!("{stem}.o")])
            .current_dir(dir),
        "gcc -c",
    );
}

fn shared(dir: &Path, name: &str, source: &str) {
    cc(dir, name, source);
    let soname = format!("-Wl,-soname,lib{name}.so");
    ok(
        Command::new("gcc")
            .args(["-shared", &format!("{name}.o"), &soname, "-o", &format!("lib{name}.so")])
            .current_dir(dir),
        "gcc -shared",
    );
}

fn archive(dir: &Path, archive: &str, members: &[&str]) {
    let members: Vec<String> = members.iter().map(|member| format!("{member}.o")).collect();
    ok(Command::new("ar").arg("rcs").arg(archive).args(&members).current_dir(dir), "ar");
}

/// Link `args` with gcc driving bald's GNU personality and run the program.
fn link_and_run(dir: &Path, args: &[&str]) -> String {
    let bin = format!("-B{}", dir.join("bin").display());
    let link = Command::new("gcc")
        .arg(&bin)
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

/// Severity: runtime. Input: compiler-generated.
/// GNU ld decides an `--as-needed` library when it reads it: it is needed
/// only if one of its definitions satisfies a symbol still undefined at
/// that point. With `--as-needed libfirst.so libsecond.so libh.a`, where
/// the program calls `foo` and both libraries define it, `libfirst.so`
/// (needed) has already defined `foo` when `libsecond.so` is read, so
/// `libsecond.so` is dropped together with its undefined `helper`, and
/// nothing extracts `libh.a(member.o)` (GNU ld 2.44: no member, no
/// `DT_NEEDED libsecond.so`). bald also leaves `libsecond.so` out of
/// `DT_NEEDED`, but its archive-extraction demand question treats the
/// earlier `--as-needed` library as dropped because it was never asked
/// about (it references nothing an archive defines), so `libsecond.so`'s
/// `helper` extracts `member.o`: its code, data and constructor
/// ("member linked") join the program. With `libfirst.so` linked
/// `--no-as-needed` bald agrees. Gcc on Ubuntu passes `--as-needed` by
/// default, so plain `gcc main.o -lfirst -lsecond libh.a` shows it.
/// Likely: crates/bald-resolve-extract-demand/src/lib.rs (`kept` /
/// `shared_definition_before` take an unasked earlier `--as-needed`
/// library as dropped).
#[test]
fn unneeded_as_needed_library_shadowed_by_an_earlier_needed_one_extracts_nothing() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let dir = scratch("shadowed-as-needed");
    cc(&dir, "main", "#include <stdio.h>\nint foo(void);\nint main(void){ printf(\"foo=%d\\n\", foo()); return 0; }\n");
    shared(&dir, "first", "int foo(void){ return 1; }\n");
    shared(&dir, "second", "int helper(void);\nint foo(void){ return helper(); }\n");
    cc(
        &dir,
        "member",
        "#include <stdio.h>\nint helper(void){ return 2; }\n\
         __attribute__((constructor)) static void init(void){ puts(\"member linked\"); }\n",
    );
    archive(&dir, "libh.a", &["member"]);
    let out = link_and_run(
        &dir,
        &["main.o", "-Wl,--as-needed", "libfirst.so", "libsecond.so", "-Wl,--no-as-needed", "libh.a"],
    );
    // GNU ld 2.44 prints only "foo=1".
    assert_eq!(out, "foo=1\n", "an unneeded --as-needed library's reference extracted an archive member");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: runtime. Input: compiler-generated.
/// GNU ld scans each archive once at its position: `main.o libearly.a
/// --as-needed libd.so --no-as-needed liblate.a user.o`, where the program
/// calls `s1`, `libd.so` defines `s1` and calls `s3`, `liblate.a(late.o)`
/// defines `s3` and `s1`, and `libearly.a(early.o)` defines `s3`. Nothing
/// references `s3` when `libearly.a` is read, so `early.o` stays out;
/// `libd.so` is needed for `s1`; its undefined `s3` extracts `late.o`, whose
/// regular `s1` then takes precedence over the library's; `user.o`'s `s3`
/// reference is already satisfied. GNU ld 2.44 prints `21` (late.o's `s1`).
/// bald does not extract `late.o` for the library's reference: it binds
/// `s1` to `libd.so` and, since `s3` is still undefined when `user.o` refers
/// to it, takes the earlier `early.o` (printing `10`, `libd`'s `s1` calling
/// early's `s3`). With an alternative provider after `liblate.a` (or the
/// same library repeated `--no-as-needed`, or inside `--start-group`), bald
/// takes that one instead; without `user.o`, or when `late.o` does not
/// also define `s1`, bald agrees. When the two `s3` providers also share
/// another strong definition, bald refuses the link ("duplicate symbol")
/// that GNU ld accepts. Found by a GNU archive/`--as-needed` differential
/// fuzzer (seeds 51, 255).
/// Likely: crates/bald-resolve-extract/src/engine.rs (the activation
/// replay after the `--as-needed` library's definitions shadow `late.o`'s
/// `s1`) and crates/bald-resolve-extract-seeds/src/activation.rs.
#[test]
fn needed_as_needed_library_reference_extracts_a_member_that_overrides_it() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let dir = scratch("override-member");
    cc(&dir, "main", "#include <stdio.h>\nint s1(void);\nint main(void){ printf(\"%d\\n\", s1()); return 0; }\n");
    cc(&dir, "early", "int s3(void){ return 10; }\n");
    cc(&dir, "late", "int s3(void){ return 20; }\nint s1(void){ return 21; }\n");
    cc(&dir, "user", "int s3(void);\nint user(void){ return s3(); }\n");
    shared(&dir, "d", "int s3(void);\nint s1(void){ return s3(); }\n");
    archive(&dir, "libearly.a", &["early"]);
    archive(&dir, "liblate.a", &["late"]);
    let out = link_and_run(
        &dir,
        &["main.o", "libearly.a", "-Wl,--as-needed", "libd.so", "-Wl,--no-as-needed", "liblate.a", "user.o"],
    );
    // GNU ld 2.44: late.o is extracted for libd.so's s3 and its s1 wins.
    assert_eq!(out, "21\n", "the --as-needed library's reference did not extract late.o");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: rejection. Input: compiler-generated.
/// An archive named twice (`-lq ... -lq`, libtool and pkg-config `Libs`
/// routinely repeat libraries; or an archive both inside and after a
/// `--start-group`) is scanned at each position, and a member already
/// extracted is never extracted again. GNU ld 2.44 links `main.o libfoo.a
/// libfoo.a` where `libfoo.a(foo.o)` is a GCC `-flto` object holding a
/// COMMON (`int counter;` under `-fcommon`, the GCC default before 10 and
/// still common in older C projects) and prints `41`. bald extracts the
/// same IR member a second time at the second listing and refuses the link:
/// "duplicate symbol: foo defined in both libfoo.a(foo.o) and
/// libfoo.a(foo.o)". With `-fno-common`, a non-LTO member, or the archive
/// named once, bald links. Found by a GNU archive/LTO differential fuzzer
/// (seed 5077: `libar0.a ... libar0.a`).
/// Likely: crates/bald-resolve-extract-seeds (late COMMON settlement,
/// `settle_late_commons`, treating the IR member's COMMON as upgradable
/// by its own definition in the repeated archive) or the GNU post-plugin
/// rescan of IR members.
#[test]
fn repeated_archive_does_not_extract_an_lto_member_with_a_common_twice() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let dir = scratch("lto-common-twice");
    std::fs::write(
        dir.join("main.c"),
        "#include <stdio.h>\nint foo(void);\nint main(void){ printf(\"%d\\n\", foo()); return 0; }\n",
    )
    .unwrap();
    std::fs::write(dir.join("foo.c"), "int counter;\nint foo(void){ return ++counter + 40; }\n").unwrap();
    ok(Command::new("gcc").args(["-O2", "-c", "main.c"]).current_dir(&dir), "gcc -c main.c");
    ok(Command::new("gcc").args(["-O2", "-flto", "-fcommon", "-c", "foo.c"]).current_dir(&dir), "gcc -flto -c foo.c");
    archive(&dir, "libfoo.a", &["foo"]);
    let out = link_and_run(&dir, &["main.o", "libfoo.a", "libfoo.a"]);
    assert_eq!(out, "41\n");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: runtime. Input: compiler-generated.
/// GNU ld enters a `-u`/`--undefined` name as undefined before it reads any
/// input, so the first archive that defines it extracts the member at its
/// position: `-u s5 main.o liba.a --as-needed libd2.so libd0.so`, where
/// `liba.a(m.o)` defines `s5`, the program calls `s1` from `libd2.so`,
/// `libd2.so` calls `s5`, and `libd0.so` also defines `s5`. GNU ld 2.44
/// extracts `m.o`; `libd0.so` then answers nothing and is dropped
/// (`NEEDED libd2.so` only; the program prints `305`). bald leaves `m.o`
/// out, treating the root as satisfied by `libd0.so` because the later
/// `libd2.so` references `s5`, so it adds `NEEDED libd0.so` and binds `s5`
/// there (prints `405`): different code runs, and the program cannot start
/// without `libd0.so`. `--require-defined=s5` behaves the same; `EXTERN(s5)`
/// in a script agrees with GNU ld. With `libd0.so` read before `liba.a`, or without
/// `-u`, bald agrees. Found by a GNU archive/`--as-needed` differential
/// fuzzer (seed 6048).
/// Likely: crates/bald-resolve-extract-worklist/src/lib.rs
/// (`drop_defined_command_line_seeds` counts a later shared library's
/// reference as an object need for an `--as-needed` definer read after the
/// archive).
#[test]
fn undefined_root_extracts_the_archive_member_before_a_later_as_needed_definer() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let dir = scratch("root-before-as-needed");
    cc(&dir, "main", "#include <stdio.h>\nint s1(void);\nint main(void){ printf(\"%d\\n\", s1()); return 0; }\n");
    cc(&dir, "m", "int s5(void){ return 305; }\n");
    archive(&dir, "liba.a", &["m"]);
    shared(&dir, "d2", "int s5(void);\nint s1(void){ return s5(); }\n");
    shared(&dir, "d0", "int s5(void){ return 405; }\n");
    let out = link_and_run(
        &dir,
        &["-Wl,-u,s5", "main.o", "liba.a", "-Wl,--as-needed", "libd2.so", "libd0.so", "-Wl,--no-as-needed"],
    );
    // GNU ld 2.44: m.o is extracted for the -u root and libd0.so dropped.
    assert_eq!(out, "305\n");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: runtime. Input: compiler-generated.
/// GNU ld enters a shared library's undefined symbols through the `--wrap`
/// lookup while loading it, and an `--as-needed` library is needed only
/// when one of its definitions resolves a symbol that is still undefined.
/// A wrapper library built with `--wrap` (`int s6(void){...}` plus
/// `__wrap_s6` calling `__real_s6`, so its dynamic table has `UND
/// __real_s6`) linked `--as-needed` with `--wrap=s6` into a program whose
/// own `main.o` already defines `s6`: GNU ld 2.44 maps `__real_s6` to the
/// program's defined `s6`, nothing is left for the library to resolve, and
/// it is dropped (no `DT_NEEDED`, prints only `main`). bald keeps it
/// (`NEEDED libd.so`, its constructor prints `libd init`), counting the
/// library's own `s6` as satisfying its wrapped reference although the
/// regular object defined `s6` first. Without the earlier definition GNU
/// ld also keeps the library (the F2230 rule), and without `--wrap` both
/// drop it. Found by a GNU archive/`--as-needed`/`--wrap` differential
/// fuzzer (seed 8133).
/// Likely: crates/bald-layout-dyn-select/src/selection.rs (the F2230
/// wrapped-reference demand ignores definitions read before the library).
#[test]
fn wrapped_real_reference_to_a_name_the_program_defines_does_not_need_the_library() {
    if !have(&["gcc"]) {
        return;
    }
    let dir = scratch("wrap-real-defined");
    cc(&dir, "main", "#include <stdio.h>\nint s6(void){ return 1; }\nint main(void){ puts(\"main\"); return 0; }\n");
    shared(
        &dir,
        "d",
        "#include <stdio.h>\nint s6(void){ return 2; }\n\
         int __real_s6(void);\nint __wrap_s6(void){ return __real_s6() + 10; }\n\
         __attribute__((constructor)) static void init(void){ puts(\"libd init\"); }\n",
    );
    let out = link_and_run(&dir, &["main.o", "-Wl,--wrap=s6", "-Wl,--as-needed", "libd.so", "-Wl,--no-as-needed"]);
    // GNU ld 2.44 drops libd.so: its constructor never runs.
    assert_eq!(out, "main\n");
    let _ = std::fs::remove_dir_all(&dir);
}
