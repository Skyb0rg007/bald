#![cfg(target_os = "linux")]
//! Undefined-symbol reports as each reference writes them (without line
//! tables). GNU ld 2.44: each reference's `source:(section+offset)` after an
//! `in function` line when the function changes, five of them, then the
//! sixth's place and "more undefined references ... follow". ld.lld 23
//! (`--threads=1`, whose order is the input's): the first three references,
//! each the source file then `object:(function)` ("in archive" for a
//! member), then how many more. Both name a missing `-l` library in their
//! own words.
use bald_test_support_base::bald_bfd_executable;
use std::process::Command;

#[test]
fn undefined_reports_and_missing_libraries_follow_each_reference() {
    let dir = std::env::temp_dir().join(format!("bald-undefined-reports-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let write = |name: &str, text: &str| std::fs::write(dir.join(name), text).unwrap();
    write("s.s", ".globl _start\n_start: call a1\ncall missing\n.section .note.GNU-stack,\"\",@progbits\n");
    write(
        "m.s",
        ".file \"m.c\"\n.text\n.globl a1, a2\n.type a1,@function\na1: call missing\ncall missing\nret\n.size a1, .-a1\n\
         .type a2,@function\na2: call missing\ncall missing\nret\n.size a2, .-a2\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    write(
        "u.s",
        ".file \"u.c\"\n.text\n.type helper,@function\nhelper: call missing\nret\n.size helper, .-helper\n\
         .globl main\n.type main,@function\nmain: call helper\ncall missing\nret\n.size main, .-main\n\
         .section .note.GNU-stack,\"\",@progbits\n",
    );
    for name in ["s", "m", "u"] {
        let status =
            Command::new("as").current_dir(&dir).args([&format!("{name}.s"), "-o", &format!("{name}.o")]).status();
        assert!(status.unwrap().success());
    }
    assert!(Command::new("ar").current_dir(&dir).args(["rcs", "libm.a", "m.o"]).status().unwrap().success());
    let stderr = |args: &[&str]| {
        let out =
            Command::new(bald_bfd_executable()).env("BALD_CACHE", "0").current_dir(&dir).args(args).output().unwrap();
        assert!(!out.status.success());
        String::from_utf8(out.stderr).unwrap()
    };
    // The references, at their offsets: s.o +6; m.o a1 +1, +6, a2 +c, +11; u.o helper +1, main +b.
    assert_eq!(
        stderr(&["-flavor", "ld.bfd", "s.o", "libm.a", "u.o", "-o", "out"]),
        "bald: error[symbol-resolution]: s.o: in function `_start':\n(.text+0x6): undefined reference to `missing'\n\
         libm.a(m.o): in function `a1':\nm.c:(.text+0x1): undefined reference to `missing'\n\
         m.c:(.text+0x6): undefined reference to `missing'\nlibm.a(m.o): in function `a2':\n\
         m.c:(.text+0xc): undefined reference to `missing'\nm.c:(.text+0x11): undefined reference to `missing'\n\
         u.o:u.c:(.text+0x1): more undefined references to `missing' follow\n"
    );
    assert_eq!(
        stderr(&["-flavor", "ld.lld", "s.o", "libm.a", "u.o", "-o", "out"]),
        "bald: error[symbol-resolution]: undefined symbol: missing\n>>> referenced by s.o:(.text+0x6)\n\
         >>> referenced by m.c\n>>>               m.o:(a1) in archive libm.a\n>>> referenced by m.c\n\
         >>>               m.o:(a1) in archive libm.a\n>>> referenced 4 more times\n"
    );
    assert_eq!(
        stderr(&["-flavor", "ld.bfd", "s.o", "-lnope", "-o", "out"]),
        "bald: error[environment]: cannot find -lnope: No such file or directory\n"
    );
    assert_eq!(
        stderr(&["-flavor", "ld.lld", "s.o", "-lnope", "-o", "out"]),
        "bald: error[environment]: unable to find library -lnope\n"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// With line tables both references name the source line: GNU ld the full
/// path (`dir/u.c:2:(.text+...)`), ld.lld the table's name, then the path
/// under the directory DWARF 5 lists (`u.c:2 (dir/u.c:2)`).
#[test]
fn undefined_reports_name_source_lines_from_dwarf() {
    let dir = std::env::temp_dir().join(format!("bald-undefined-lines-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("u.c"), "void missing(void);\nvoid helper(void) { missing(); }\n").unwrap();
    std::fs::write(dir.join("s.s"), ".globl _start\n_start: ret\n.section .note.GNU-stack,\"\",@progbits\n").unwrap();
    let compiled =
        Command::new("gcc").current_dir(&dir).args(["-g", "-gdwarf-5", "-O0", "-c", "u.c", "-o", "u.o"]).status();
    assert!(compiled.unwrap().success());
    assert!(Command::new("as").current_dir(&dir).args(["s.s", "-o", "s.o"]).status().unwrap().success());
    let stderr = |personality: &str| {
        let out = Command::new(bald_bfd_executable())
            .env("BALD_CACHE", "0")
            .current_dir(&dir)
            .args(["-flavor", personality, "s.o", "u.o", "-o", "out"])
            .output()
            .unwrap();
        String::from_utf8(out.stderr).unwrap()
    };
    let path = dir.join("u.c");
    let path = path.display();
    let gnu = stderr("ld.bfd");
    assert!(gnu.contains(&format!("u.o: in function `helper':\n{path}:2:(.text+0x")), "{gnu}");
    let lld = stderr("ld.lld");
    assert!(lld.contains(&format!(">>> referenced by u.c:2 ({path}:2)\n>>>               u.o:(helper)")), "{lld}");
    let _ = std::fs::remove_dir_all(&dir);
}
