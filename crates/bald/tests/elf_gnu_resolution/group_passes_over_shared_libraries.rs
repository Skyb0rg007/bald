#![cfg(target_os = "linux")]
//! Archive groups that hold `--as-needed` DSOs: which library a later group
//! pass keeps or binds, compared with GNU ld 2.44 and LLD by `DT_NEEDED` and
//! the program's exit status.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::gnu_ld;
use std::path::{Path, PathBuf};

const MAIN: &str = ".text\n.globl _start\n_start: call wrapper\nmov %eax,%edi\nmov $60,%eax\nsyscall\n";
const LOADER: &str = "--dynamic-linker=/lib64/ld-linux-x86-64.so.2";

/// `main.o`, whose `_start` exits with `wrapper()`, and the archive
/// `wrapper.a` holding `wrapper_source`.
fn setup(wrapper_source: &str) -> Option<AsmLinks> {
    let t = AsmLinks::ready(&["clang", "ar", "readelf"], true)?;
    t.obj("main", MAIN);
    t.obj("wrapper", wrapper_source);
    t.archive("wrapper", &["wrapper.o"]);
    Some(t)
}

/// `main.o --as-needed --start-group <libraries> --end-group`, run with
/// `-rpath` at the scratch directory.
fn group_link(t: &AsmLinks, linker: &Path, libraries: &[&str]) {
    let root = t.path("");
    let args = [
        &["main.o", "--as-needed", "--start-group"],
        libraries,
        &["--end-group", LOADER, "-rpath", root.to_str().unwrap()],
    ];
    t.link_ok(linker, &args.concat());
}

fn gnu_and_bald(t: &AsmLinks) -> [PathBuf; 2] {
    [gnu_ld(), t.bald("ld.bfd")]
}

/// A later loose input is outside the group and cannot retain an earlier
/// as-needed DSO in GNU mode; LLD keeps it.
#[test]
fn a_group_reconsiders_an_as_needed_library() {
    let Some(t) = setup(".text\n.globl wrapper\nwrapper: jmp value\n") else { return };
    t.dso(&gnu_ld(), "libvalue", ".text\n.globl value\nvalue: mov $42,%eax\nret\n");
    for linker in t.pairs().iter().flatten() {
        for libraries in [["libvalue.so", "wrapper.a"], ["wrapper.a", "libvalue.so"]] {
            group_link(&t, linker, &libraries);
            assert!(t.needs("libvalue.so"), "{} {libraries:?}", linker.display());
            assert_eq!(t.exit_code("out"), Some(42), "{} {libraries:?}", linker.display());
        }
        let result =
            t.link(linker, &["--as-needed", "--start-group", "libvalue.so", "--end-group", "main.o", "wrapper.a"]);
        let lld = linker.file_name().unwrap() == "ld.lld";
        assert_eq!(result.status.success(), lld, "{}: {}", linker.display(), String::from_utf8_lossy(&result.stderr));
    }
}

#[test]
fn preparsed_archive_members_keep_their_group_rank() {
    let Some(t) =
        setup(".text\n.globl wrapper\nwrapper: jmp value\n.section .debug.padding,\"\",@progbits\n.space 8388608\n")
    else {
        return;
    };
    t.dso(&gnu_ld(), "libvalue", ".text\n.globl value\nvalue: mov $42,%eax\nret\n");
    let root = t.path("");
    for linker in gnu_and_bald(&t) {
        let args =
            ["main.o", "--strip-debug", "--as-needed", "--start-group", "libvalue.so", "wrapper.a", "--end-group"];
        t.link_ok(&linker, &[&args[..], &[LOADER, "-rpath", root.to_str().unwrap()]].concat());
        assert_eq!(t.exit_code("out"), Some(42), "{}", linker.display());
    }
}

#[test]
fn a_later_library_wins_before_an_earlier_group_library_is_revisited() {
    let Some(t) = setup(".text\n.globl wrapper\nwrapper: jmp value\n") else { return };
    for (name, value) in [("early", 99), ("late", 42)] {
        t.dso(&gnu_ld(), name, &format!(".text\n.globl value\nvalue: mov ${value},%eax\nret\n"));
    }
    for linker in gnu_and_bald(&t) {
        group_link(&t, &linker, &["early.so", "wrapper.a", "late.so"]);
        assert!(!t.needs("early.so"), "{}", linker.display());
        assert!(t.needs("late.so"), "{}", linker.display());
        assert_eq!(t.exit_code("out"), Some(42), "{}", linker.display());
    }
}

#[test]
fn a_weak_group_reference_does_not_retain_an_as_needed_library() {
    let Some(t) = setup(
        ".text\n.globl wrapper\n.weak value\nwrapper: mov value@GOTPCREL(%rip),%rax\ntest %rax,%rax\n\
         setne %al\nmovzbl %al,%eax\nret\n",
    ) else {
        return;
    };
    t.dso(&gnu_ld(), "libvalue", ".text\n.globl value\nvalue: ret\n");
    for linker in t.pairs().iter().flatten() {
        group_link(&t, linker, &["libvalue.so", "wrapper.a"]);
        assert!(!t.needs("libvalue.so"), "{}", linker.display());
        assert_eq!(t.exit_code("out"), Some(0), "{}", linker.display());
    }
}

#[test]
fn a_needed_library_can_extract_a_group_member() {
    let Some(t) = setup(".text\n.globl wrapper\nwrapper: jmp value\n") else { return };
    t.obj("support", ".text\n.globl helper\nhelper: mov $23,%eax\nret\n");
    t.archive("support", &["support.o"]);
    t.dso(&gnu_ld(), "libvalue", ".text\n.globl value\nvalue: call helper@PLT\nadd $19,%eax\nret\n");
    for linker in t.pairs().iter().flatten() {
        group_link(&t, linker, &["libvalue.so", "wrapper.a", "support.a"]);
        assert_eq!(t.exit_code("out"), Some(42), "{}", linker.display());
    }
}

#[test]
fn a_grouped_library_shadows_an_earlier_archive() {
    let Some(t) = setup(".text\n.globl wrapper\nwrapper: jmp value\n") else { return };
    t.obj("earlier", ".text\n.globl value\nvalue: mov $99,%eax\nret\n");
    t.archive("earlier", &["earlier.o"]);
    t.dso(&gnu_ld(), "libvalue", ".text\n.globl value\nvalue: mov $42,%eax\nret\n");
    let root = t.path("");
    for linker in gnu_and_bald(&t) {
        for libraries in [["earlier.a", "libvalue.so", "wrapper.a"], ["earlier.a", "wrapper.a", "libvalue.so"]] {
            t.write("group.ld", &format!("GROUP ( {} )", libraries.join(" ")));
            let explicit = [&["--start-group"][..], &libraries, &["--end-group"]].concat();
            for group in [&["group.ld"][..], &explicit] {
                t.link_ok(&linker, &[&["main.o"], group, &[LOADER, "-rpath", root.to_str().unwrap()]].concat());
                assert_eq!(t.exit_code("out"), Some(42), "{} {group:?}", linker.display());
            }
        }
    }
}
