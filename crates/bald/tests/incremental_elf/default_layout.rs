#![cfg(not(windows))]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, run};
use bald_test_support_elf::elf_harness::x86_64_host;
use std::process::Command;

const ENTRY: &str = ".text\n.globl _start\n_start: mov $42,%edi; mov $60,%eax; syscall\n";

/// Links take the incremental layout unless the command line looks like a
/// release build or says otherwise. The object carries debug information,
/// which leaves the default to the command line.
#[test]
fn links_are_incremental_by_default_and_release_links_are_not() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("entry.s", ENTRY, &["-g"]);
    let link = |flags: &[&str]| {
        let output = Command::new(bald_executable())
            .current_dir(t.dir.path())
            .args(["--no-fork", "-o", "out", "entry.o"])
            .args(flags)
            .env("BALD_CACHE", "0")
            .env_remove("BALD_INTERNAL_TEST_DEFAULT_INCREMENTAL")
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(run(&t.path("out")).status.code(), Some(42));
        std::fs::read(t.path("out")).unwrap()
    };
    let incremental = link(&["--incremental"]);
    let full = link(&["--no-incremental"]);
    assert_ne!(incremental, full);
    assert_eq!(link(&[]), incremental);
    assert_eq!(link(&["--gc-sections"]), link(&["--gc-sections", "--incremental"]));
    for release in [&["-O1"][..], &["--icf=all"]] {
        let mut forced = release.to_vec();
        forced.push("--no-incremental");
        assert_eq!(link(release), link(&forced), "{release:?}");
        forced.pop();
        forced.push("--incremental");
        assert_ne!(link(release), link(&forced), "{release:?}");
    }
}

/// With nothing on the command line to go by, the link's own objects
/// decide: debug information keeps the layout, its absence drops it. The
/// compiler's startup objects do not count.
#[test]
fn objects_without_debug_information_link_in_full_by_default() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("debug.s", ENTRY, &["-g"]);
    t.compile("release.s", ENTRY, &[]);
    t.compile("crt1.s", ".text\n.globl helper\nhelper: ret\n", &["-g"]);
    let link = |inputs: &[&str], flags: &[&str]| {
        let output = Command::new(bald_executable())
            .current_dir(t.dir.path())
            .args(["--no-fork", "-o", "out"])
            .args(inputs)
            .args(flags)
            .env("BALD_CACHE", "0")
            .env_remove("BALD_INTERNAL_TEST_DEFAULT_INCREMENTAL")
            .env_remove("COLLECT_GCC_OPTIONS")
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(run(&t.path("out")).status.code(), Some(42));
        std::fs::read(t.path("out")).unwrap()
    };
    assert_eq!(link(&["debug.o"], &[]), link(&["debug.o"], &["--incremental"]));
    assert_eq!(link(&["release.o"], &[]), link(&["release.o"], &["--no-incremental"]));
    assert_ne!(link(&["release.o"], &[]), link(&["release.o"], &["--incremental"]));
    // A startup object built with -g does not make a release link incremental.
    assert_eq!(link(&["crt1.o", "release.o"], &[]), link(&["crt1.o", "release.o"], &["--no-incremental"]));
}

/// `BALD_INCREMENTAL` is `--incremental` or `--no-incremental` for a
/// command line that gives neither, and either option wins over it. It
/// holds whatever the defaults would choose, the test switch included.
#[test]
fn incremental_variable_stands_for_the_options() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("entry.s", ENTRY, &["-g"]);
    let link = |flags: &[&str], variable: Option<&str>| {
        let mut command = Command::new(bald_executable());
        command.current_dir(t.dir.path()).args(["--no-fork", "-o", "out", "entry.o"]).args(flags);
        command.env("BALD_CACHE", "0");
        match variable {
            Some(value) => command.env("BALD_INCREMENTAL", value),
            None => command.env_remove("BALD_INCREMENTAL"),
        };
        let output = command.output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(run(&t.path("out")).status.code(), Some(42));
        std::fs::read(t.path("out")).unwrap()
    };
    let incremental = link(&["--incremental"], None);
    let full = link(&["--no-incremental"], None);
    assert_ne!(incremental, full);
    // -O1 makes the default full: the variable turns the layout on all the
    // same, as `--incremental` does.
    assert_eq!(link(&["-O1"], Some("1")), link(&["-O1", "--incremental"], None));
    assert_eq!(link(&[], Some("1")), incremental);
    assert_eq!(link(&[], Some("0")), full);
    assert_eq!(link(&["--no-incremental"], Some("1")), full);
    assert_eq!(link(&["--incremental"], Some("0")), incremental);
    for refused in ["", "yes", "on", "2"] {
        let output = Command::new(bald_executable())
            .current_dir(t.dir.path())
            .args(["--no-fork", "-o", "refused", "entry.o"])
            .env("BALD_INCREMENTAL", refused)
            .output()
            .unwrap();
        assert!(!output.status.success(), "BALD_INCREMENTAL={refused:?} accepted");
        assert!(String::from_utf8_lossy(&output.stderr).contains("BALD_INCREMENTAL"), "{refused:?}");
    }
}
