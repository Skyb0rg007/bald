#![cfg(target_os = "linux")]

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
